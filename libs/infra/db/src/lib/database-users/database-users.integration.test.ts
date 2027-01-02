/**
 * Real-Postgres integration tests for the roles' database users (issue #498,
 * ADR-019 Decisions 8 and 9).
 *
 * What only a database can prove: once the grants map is applied, `web` and
 * `api` cannot read `realm_keys` and the signer can read and write it; `web`
 * cannot write `realm_public_keys`; a second run leaves the same grants; no
 * role user can alter, drop, create or truncate a table, nor change a row of
 * `audit_logs`; every role user reads the migrations journal its boot check
 * reads; and a run that would leave a user other privileges than the map's
 * (a user that is the owner, a superuser, one that does not exist, a grant
 * through PUBLIC) is refused and changes nothing. The auth server's suite
 * `database-users.integration.test.ts` runs each role's routes as its user.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Database, NewRealmKey } from '../../types';
import { createAdminActSessionsRepository } from '../repositories/admin-act-sessions.repository';
import { createAdminApprovalsRepository } from '../repositories/admin-approvals.repository';
import { createAdminAuditLogRepository } from '../repositories/admin-audit-log.repository';
import { createAgentActionsRepository } from '../repositories/agent-actions.repository';
import { createAgentAvatarsRepository } from '../repositories/agent-avatars.repository';
import { createAgentBindingsRepository } from '../repositories/agent-bindings.repository';
import { createAgentTokenLedgerRepository } from '../repositories/agent-token-ledger.repository';
import { createAgentsRepository } from '../repositories/agents.repository';
import { createAuthorizationCodesRepository } from '../repositories/authorization-codes.repository';
import { createGroupsRepository } from '../repositories/groups.repository';
import {
  type IntegrationDb,
  setupIntegrationDb,
} from '../repositories/integration-setup';
import { createRealmAuthMethodPluginsRepository } from '../repositories/realm-auth-method-plugins.repository';
import { createRealmKeysRepository } from '../repositories/realm-keys.repository';
import { createRealmsRepository } from '../repositories/realms.repository';
import { createRefreshTokensRepository } from '../repositories/refresh-tokens.repository';
import { createUserAttributesRepository } from '../repositories/user-attributes.repository';
import { createUserCredentialsRepository } from '../repositories/user-credentials.repository';
import { createUsersRepository } from '../repositories/users.repository';
import {
  applyDatabaseUserGrants,
  checkDatabaseUserGrants,
  DatabaseUserGrantsError,
} from './apply';
import {
  DATABASE_ROLES,
  type DatabaseRole,
  type DatabaseUserAssignment,
} from './roles';

const USERS: DatabaseUserAssignment = {
  web: 'qauth_web',
  api: 'qauth_api',
  admin: 'qauth_admin',
  signer: 'qauth_signer',
  delivery: 'qauth_delivery',
};

/** A user `web` and `signer` share, as when they run in one process. */
const FRONT = 'qauth_front';

const PUBLIC_JWK = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
};
const PUBLISH_AT = 1_800_000_000_000;

/** One grant a user holds, as the catalogs store it. */
interface HeldGrant {
  kind: string;
  object: string;
  grantee: string;
  privilege: string;
}

describe('the roles’ database users (real Postgres, #498)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  const pools = new Map<string, Pool>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    // A container of its own: roles are cluster-wide and outlive the
    // database, so on a shared server their fixed names would meet the next
    // suite's.
    ctx = await setupIntegrationDb({ privateContainer: true });
    for (const user of [...Object.values(USERS), FRONT]) {
      await ctx.database.pool.query(
        `CREATE ROLE ${user} LOGIN PASSWORD '${user}'`
      );
    }
    await applyDatabaseUserGrants(
      { connectionString: ctx.connectionString },
      USERS
    );
  }, 180_000);

  afterAll(async () => {
    await Promise.all([...pools.values()].map((pool) => pool.end()));
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function owner(): Pool {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.pool;
  }

  function target() {
    if (!ctx) throw new Error('no ctx');
    return { connectionString: ctx.connectionString };
  }

  /** A pool that connects as `user`. */
  function as(user: string): Pool {
    if (!ctx) throw new Error('no ctx');
    let pool = pools.get(user);
    if (pool === undefined) {
      const url = new URL(ctx.connectionString);
      url.username = user;
      url.password = user;
      pool = new Pool({ connectionString: url.toString(), max: 2 });
      pools.set(user, pool);
    }
    return pool;
  }

  function roleUser(role: DatabaseRole): Pool {
    return as(USERS[role]);
  }

  /** The SQLSTATE behind a rejected promise. */
  async function sqlState(promise: Promise<unknown>): Promise<string> {
    try {
      await promise;
    } catch (error) {
      let current: unknown = error;
      while (current && typeof current === 'object') {
        const candidate = current as { code?: unknown; cause?: unknown };
        if (
          typeof candidate.code === 'string' &&
          /^[0-9A-Z]{5}$/.test(candidate.code)
        ) {
          return candidate.code;
        }
        current = candidate.cause;
      }
      throw error;
    }
    throw new Error('expected the statement to fail');
  }

  /** 42501, insufficient_privilege: what Postgres answers a statement a user may not run. */
  const DENIED = '42501';

  async function seedRealm(): Promise<string> {
    const { rows } = await owner().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ($1) RETURNING id`,
      [`realm-${Math.random().toString(36).slice(2)}`]
    );
    return defined(rows[0]).id;
  }

  function keyRow<T extends Partial<NewRealmKey>>(
    realmId: string,
    overrides: T
  ): NewRealmKey & T {
    return {
      realmId,
      purpose: 'token_signing',
      algorithm: 'EdDSA',
      kid: `kid-${Math.random().toString(36).slice(2)}`,
      status: 'active',
      ciphertext: Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x80]),
      iv: Buffer.alloc(12, 7),
      wrappedDek: Buffer.alloc(40, 9),
      kekRef: '0123456789abcdef',
      aadVersion: 1,
      ...overrides,
    };
  }

  /** Every grant the named users hold in the schemas, from the catalogs. */
  async function heldGrants(users: readonly string[]): Promise<HeldGrant[]> {
    const { rows } = await owner().query<HeldGrant>(
      `SELECT 'table' AS kind, n.nspname || '.' || c.relname AS object,
              a.grantee::regrole::text AS grantee, a.privilege_type AS privilege
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE n.nspname IN ('public', 'drizzle') AND a.grantee::regrole::text = ANY($1::text[])
       UNION ALL
       SELECT 'column', n.nspname || '.' || c.relname || '.' || att.attname,
              a.grantee::regrole::text, a.privilege_type
         FROM pg_attribute att
         JOIN pg_class c ON c.oid = att.attrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(att.attacl) a
        WHERE n.nspname IN ('public', 'drizzle') AND a.grantee::regrole::text = ANY($1::text[])
       UNION ALL
       SELECT 'function', p.oid::regprocedure::text, a.grantee::regrole::text, a.privilege_type
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL aclexplode(p.proacl) a
        WHERE n.nspname = 'public' AND a.grantee::regrole::text = ANY($1::text[])
       UNION ALL
       SELECT 'schema', n.nspname, a.grantee::regrole::text, a.privilege_type
         FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
        WHERE n.nspname IN ('public', 'drizzle') AND a.grantee::regrole::text = ANY($1::text[])
       ORDER BY 1, 2, 3, 4`,
      [users]
    );
    return rows;
  }

  it('keeps realm_keys from web and api, and lets the signer read and write it', async () => {
    const realmId = await seedRealm();
    for (const role of ['web', 'api', 'admin', 'delivery'] as const) {
      await expect(
        sqlState(roleUser(role).query(`SELECT * FROM realm_keys`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(roleUser(role).query(`SELECT kid FROM realm_keys`)),
        role
      ).resolves.toBe(DENIED);
    }

    // The signer's own repository, on its own user: it stores a key with its
    // public row, reads it, retires it and deletes it.
    const keys = createRealmKeysRepository(
      drizzle(roleUser('signer')) as unknown as Database
    );
    const scoped = {
      purpose: 'upstream_client_assertion',
      algorithm: 'RS256',
      scopeId: 'idp-1',
    };
    const created = await keys.create({
      key: keyRow(realmId, { ...scoped, publishAt: PUBLISH_AT }),
      publicJwk: PUBLIC_JWK,
    });
    expect(await keys.findByKid(realmId, created.kid)).toMatchObject({
      status: 'active',
    });
    await expect(
      keys.updateStatus(realmId, created.kid, {
        status: 'retired',
        retireAt: PUBLISH_AT + 1,
        unpublishAt: PUBLISH_AT + 2,
      })
    ).resolves.toMatchObject({ status: 'retired' });
    await expect(
      keys.deleteByScope(realmId, scoped.purpose, scoped.scopeId)
    ).resolves.toEqual([created.kid]);
    await expect(keys.findByKid(realmId, created.kid)).resolves.toBeUndefined();
  });

  it('lets every role read realm_public_keys and only the signer write it', async () => {
    const realmId = await seedRealm();
    const keys = createRealmKeysRepository(
      drizzle(roleUser('signer')) as unknown as Database
    );
    const created = await keys.create({
      key: keyRow(realmId, { publishAt: PUBLISH_AT }),
      publicJwk: PUBLIC_JWK,
    });
    for (const role of DATABASE_ROLES) {
      const { rows } = await roleUser(role).query(
        `SELECT kid FROM realm_public_keys WHERE realm_id = $1`,
        [realmId]
      );
      expect(rows, role).toEqual([{ kid: created.kid }]);
    }
    for (const role of ['web', 'api', 'admin', 'delivery'] as const) {
      const user = roleUser(role);
      await expect(
        sqlState(
          user.query(
            `INSERT INTO realm_public_keys (realm_id, kid, purpose, algorithm, public_jwk, publish_at)
             VALUES ($1, 'forged', 'token_signing', 'EdDSA', $2, $3)`,
            [realmId, PUBLIC_JWK, PUBLISH_AT]
          )
        ),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`UPDATE realm_public_keys SET unpublish_at = 0`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`DELETE FROM realm_public_keys`)),
        role
      ).resolves.toBe(DENIED);
    }
  });

  it("lets api read the type and the two switches of a realm's plugin state, and no other column (#1656)", async () => {
    const realmId = await seedRealm();
    await createRealmAuthMethodPluginsRepository(
      drizzle(owner()) as unknown as Database
    ).save(
      realmId,
      'corp',
      {
        enabled: true,
        config: { clientId: 'qauth' },
        secrets: {},
        binding: {
          package: '@example/qauth-plugin-corp-sso',
          type: 'corp_sso',
        },
      },
      null
    );

    // What the api role asks of the table, on its own user.
    const plugins = createRealmAuthMethodPluginsRepository(
      drizzle(roleUser('api')) as unknown as Database
    );
    expect(await plugins.vouchesForAccounts(realmId, 'corp_sso')).toBe(true);
    expect(await plugins.findVerifiedSwitch(realmId, 'corp_sso')).toBe(true);

    const { rows } = await owner().query<{ name: string }>(
      `SELECT attname AS name FROM pg_attribute
        WHERE attrelid = 'public.realm_auth_method_plugins'::regclass
          AND attnum > 0 AND NOT attisdropped
          AND has_column_privilege($1, attrelid, attnum, 'SELECT')
        ORDER BY attname`,
      [USERS.api]
    );
    expect(rows.map(({ name }) => name)).toEqual([
      'enabled',
      'marks_verified',
      'plugin_type',
      'realm_id',
    ]);
    for (const column of ['config', 'secrets', 'plugin_id']) {
      expect(
        await sqlState(
          roleUser('api').query(
            `SELECT ${column} FROM realm_auth_method_plugins`
          )
        ),
        column
      ).toBe(DENIED);
    }
  });

  it('lets api record, lock and purge the agent token ledger, and no other role touch it (#1672)', async () => {
    const realmId = await seedRealm();
    const insert = `INSERT INTO agent_token_ledger
        (jti, tree_id, node_id, realm_id, user_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
      VALUES (uuidv7(), uuidv7(), uuidv7(), '${realmId}', uuidv7(), 'root', 'agent', '[]', '[]', 0, 1, 2)`;
    const statements = [
      insert,
      'SELECT * FROM agent_token_ledger',
      'SELECT * FROM agent_token_ledger FOR UPDATE',
      'UPDATE agent_token_ledger SET revoked_at = 3',
      'DELETE FROM agent_token_ledger',
    ];

    for (const statement of statements) {
      const { rowCount } = await roleUser('api').query(statement);
      expect(rowCount, statement).toBe(1);
    }
    for (const role of ['web', 'admin', 'signer', 'delivery'] as const) {
      for (const statement of statements) {
        expect(
          await sqlState(roleUser(role).query(statement)),
          `${role}: ${statement}`
        ).toBe(DENIED);
      }
    }

    // The purges read more than they delete, all of it as `api`.
    await roleUser('api').query(insert);
    const ledger = createAgentTokenLedgerRepository(
      drizzle(roleUser('api')) as unknown as Database
    );
    const purge = { expiredBefore: PUBLISH_AT, now: PUBLISH_AT, limit: 10 };
    expect(await ledger.deleteOldRows(purge)).toBe(0);
    expect(await ledger.deleteEndedTrees(purge)).toBe(1);
  });

  it('lets api store, read and purge what agents did, and no other role touch it (#1678)', async () => {
    const realmId = await seedRealm();
    const subjectJti = randomUUID();
    await roleUser('api').query(
      `INSERT INTO agent_token_ledger
         (jti, tree_id, node_id, realm_id, user_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
       VALUES ($1, uuidv7(), uuidv7(), $2, uuidv7(), 'root', 'agent', '[]', '[]', 0, 1, 2)`,
      [subjectJti, realmId]
    );
    const on = drizzle(roleUser('api')) as unknown as Database;
    const actions = createAgentActionsRepository(on);
    const report = (setJti: string) =>
      actions.insert({
        realmId,
        transmitterClientId: 'notes-api',
        setJti,
        source: 'resource',
        subjectJti,
        action: 'tool.call',
        resource: 'https://api.example.com/notes',
        decision: 'allow',
        occurredAt: 1,
      });
    expect(await report('1')).toBe('stored');
    expect(await report('1')).toBe('duplicate');
    expect(await report('2')).toBe('stored');
    const page = { limit: 10 };
    const [stored] = await actions.pageByRealm(realmId, page);
    expect(
      await actions.pageByTree(realmId, defined(stored).treeId, page)
    ).toHaveLength(2);

    for (const role of DATABASE_ROLES) {
      for (const statement of [
        `UPDATE agent_actions SET reason = 'changed'`,
        ...(role === 'api'
          ? []
          : [
              'SELECT * FROM agent_actions',
              'DELETE FROM agent_actions',
              `INSERT INTO agent_actions
                 (realm_id, transmitter_client_id, set_jti, source, subject_jti, tree_id, user_id, action, resource, decision, occurred_at, received_at)
               VALUES ('${realmId}', 'notes-api', '3', 'resource', uuidv7(), uuidv7(), uuidv7(), 'a', 'r', 'allow', 1, 1)`,
            ]),
      ])
        expect(
          await sqlState(roleUser(role).query(statement)),
          `${role}: ${statement}`
        ).toBe(DENIED);
    }

    expect(
      await actions.deleteOld({ receivedBefore: Date.now() * 2, limit: 1 })
    ).toBe(1);
    const ledger = createAgentTokenLedgerRepository(on);
    expect(
      await ledger.deleteEndedTrees({
        expiredBefore: PUBLISH_AT,
        now: PUBLISH_AT,
        limit: 10,
      })
    ).toBe(1);
    expect(await actions.pageByRealm(realmId, page)).toEqual([]);
  });

  it('lets web, api and admin end a tree through the function alone, and api mark and purge the record (#1702, #1736)', async () => {
    const realmId = await seedRealm();
    const tree = '0199f9a0-11aa-7b22-8c33-4d44e55f6601';
    const end = (role: DatabaseRole) =>
      roleUser(role).query(
        `SELECT agent_tree_end('${realmId}', '${tree}', NULL, NULL, 'system', 'client_revocation', 3) AS marked`
      );
    for (const role of ['web', 'api', 'admin'] as const) {
      await roleUser('api').query(`INSERT INTO agent_token_ledger
          (jti, tree_id, node_id, realm_id, user_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
        VALUES (uuidv7(), '${tree}', uuidv7(), '${realmId}', uuidv7(), 'root', 'agent', '[]', '[]', 0, 1, 2)`);
      expect((await end(role)).rows, role).toEqual([{ marked: 1 }]);
      await roleUser('api').query('DELETE FROM agent_token_ledger');
    }
    for (const role of ['signer', 'delivery'] as const)
      expect(await sqlState(end(role)), role).toBe(DENIED);

    for (const role of DATABASE_ROLES) {
      for (const statement of [
        `INSERT INTO agent_tree_ends (tree_id, realm_id, user_id, whole_tree, ended_by, reason, ended_at)
           VALUES (uuidv7(), '${realmId}', uuidv7(), true, 'system', 'client_revocation', 3)`,
        ...(role === 'api'
          ? []
          : [
              'SELECT * FROM agent_tree_ends',
              'UPDATE agent_tree_ends SET announced_at = 3',
              'DELETE FROM agent_tree_ends',
            ]),
      ])
        expect(
          await sqlState(roleUser(role).query(statement)),
          `${role}: ${statement}`
        ).toBe(DENIED);
    }
    const ledgerDb = drizzle(roleUser('api')) as unknown as Database;
    const ledger = createAgentTokenLedgerRepository(ledgerDb);
    const untold = await ledger.listUnannounced({ limit: 10 });
    expect(untold).toHaveLength(3);
    for (const { id } of untold)
      expect(await ledger.markAnnounced(id, 4, ledgerDb)).toMatchObject({
        treeId: tree,
        wholeTree: true,
      });
    expect(await ledger.listUnannounced({ limit: 10 })).toEqual([]);
    expect(
      await ledger.deleteOldEnds({ expiredBefore: PUBLISH_AT, limit: 10 })
    ).toBe(3);
  });

  it('ends a tree with its refresh token, whichever role revokes it (#1711)', async () => {
    const realmId = await seedRealm();
    const { rows: seeded } = await owner().query<{
      user_id: string;
      client_id: string;
    }>(
      `WITH u AS (INSERT INTO users (realm_id) VALUES ($1) RETURNING id),
            c AS (INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
                  VALUES ($1, 'tree-agent', 'hash', 'Agent', '["https://agent.example.com/cb"]') RETURNING id)
       SELECT u.id AS user_id, c.id AS client_id FROM u, c`,
      [realmId]
    );
    const { user_id: userId, client_id: clientId } = defined(seeded[0]);
    for (const role of ['web', 'api', 'admin'] as const) {
      const { rows: trees } = await owner().query<{ tree_id: string }>(
        `INSERT INTO agent_token_ledger
           (jti, tree_id, node_id, realm_id, user_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
         VALUES (uuidv7(), uuidv7(), uuidv7(), $1, $2, 'root', 'tree-agent', '[]', '[]', 0, 1, 2)
         RETURNING tree_id`,
        [realmId, userId]
      );
      const { tree_id: treeId } = defined(trees[0]);
      await owner().query(
        `INSERT INTO refresh_tokens
           (user_id, oauth_client_id, token_hash, family_created_at, consent_basis, expires_at, tree_id, granted_aud)
         VALUES ($1, $2, lpad($3, 64, '0'), 1, 'user', $4, $5, '[]')`,
        [userId, clientId, role, Date.now() + 60_000, treeId]
      );

      await roleUser(role).query(
        `UPDATE refresh_tokens SET revoked = true, revoked_reason = 'logout' WHERE tree_id = $1`,
        [treeId]
      );

      const { rows } = await owner().query(
        'SELECT ended_by, reason FROM agent_tree_ends WHERE tree_id = $1',
        [treeId]
      );
      expect(rows, role).toEqual([{ ended_by: 'system', reason: 'logout' }]);
    }
  });

  it('tells admin how many nodes a change of a client would end, and nothing more of the ledger (#1725)', async () => {
    const realmId = await seedRealm();
    await owner().query(
      `INSERT INTO agent_token_ledger
         (jti, tree_id, node_id, realm_id, user_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
       VALUES (uuidv7(), uuidv7(), uuidv7(), $1, uuidv7(), 'root', 'tree-agent', '["agent:exec"]', '[]', 0, 1, $2)`,
      [realmId, Date.now() + 60_000]
    );
    const count = (role: DatabaseRole) =>
      createAgentTokenLedgerRepository(
        drizzle(roleUser(role)) as unknown as Database
      ).countNodesEnding(realmId, [
        { clientId: 'tree-agent', keeps: 'readonly' },
      ]);

    expect(await count('admin')).toBe(1);
    expect(
      await sqlState(
        roleUser('admin').query('SELECT * FROM agent_token_ledger')
      )
    ).toBe(DENIED);
    // Nor through what the count is made of.
    for (const statement of [
      `SELECT * FROM agent_nodes_above('${realmId}', '{tree-agent}', '{NULL}', 0)`,
      `SELECT agent_mode_rank('exec')`,
    ])
      expect(
        await sqlState(roleUser('admin').query(statement)),
        statement
      ).toBe(DENIED);
    for (const role of ['web', 'api', 'signer', 'delivery'] as const)
      expect(
        await sqlState(
          roleUser(role).query(
            `SELECT agent_nodes_ending('${realmId}', '{tree-agent}', '{NULL}')`
          )
        ),
        role
      ).toBe(DENIED);
  });

  it('ends the nodes of a client and the trees of an account for the roles that delete them (#1725)', async () => {
    const realmId = await seedRealm();
    const deletions = [
      ['api', 'DELETE FROM oauth_clients WHERE id = $1', 'client_deleted'],
      ['admin', 'DELETE FROM oauth_clients WHERE id = $1', 'client_deleted'],
      [
        'web',
        'UPDATE oauth_clients SET suspended = true WHERE id = $1',
        'client_suspended',
      ],
      [
        'admin',
        `SELECT users_delete_account('${realmId}', $1)`,
        'account_deleted',
      ],
      [
        'api',
        `SELECT users_delete_own_account('${realmId}', $1)`,
        'account_deleted',
      ],
    ] as const;
    for (const [role, statement, reason] of deletions) {
      const { rows } = await owner().query<{
        user_id: string;
        client_id: string;
        tree_id: string;
      }>(
        `WITH u AS (INSERT INTO users (realm_id) VALUES ($1) RETURNING id),
              c AS (INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
                    VALUES ($1, uuidv7()::text, 'hash', 'Agent', '["https://agent.example.com/cb"]')
                    RETURNING id, client_id)
         INSERT INTO agent_token_ledger
           (jti, tree_id, node_id, realm_id, user_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
         SELECT uuidv7(), uuidv7(), c.id, $1, u.id, 'root', c.client_id, '[]', '[]', 0, 1, $2::bigint FROM u, c
         RETURNING user_id, node_id AS client_id, tree_id`,
        [realmId, Date.now() + 60_000]
      );
      const { user_id, client_id, tree_id } = defined(rows[0]);

      await roleUser(role).query(statement, [
        reason === 'account_deleted' ? user_id : client_id,
      ]);

      const { rows: ends } = await owner().query(
        'SELECT ended_by, reason, whole_tree FROM agent_tree_ends WHERE tree_id = $1',
        [tree_id]
      );
      expect(ends, `${role}: ${statement}`).toEqual([
        { ended_by: 'system', reason, whole_tree: true },
      ]);
    }
  });

  it('lets api and admin end and count the trees of an agent through functions alone, and admin lock one it may not change (#1704)', async () => {
    const realmId = await seedRealm();
    const { rows: users } = await owner().query<{ id: string }>(
      'INSERT INTO users (realm_id) VALUES ($1) RETURNING id',
      [realmId]
    );
    const userId = defined(users[0]).id;
    const on = (role: DatabaseRole) =>
      drizzle(roleUser(role)) as unknown as Database;
    const agent = await createAgentsRepository(on('api')).create(realmId, {
      handle: 'ended-bot',
      displayName: 'Ended bot',
      ownerUserId: userId,
    });
    if (agent === 'handle_taken') throw new Error('the handle was free');

    for (const role of ['api', 'admin'] as const) {
      await owner().query(
        `INSERT INTO agent_token_ledger
           (jti, tree_id, node_id, realm_id, user_id, agent_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
         VALUES (uuidv7(), uuidv7(), uuidv7(), $1, $2, $3, 'root', 'agent', '[]', '[]', 0, 1, $4)`,
        [realmId, userId, agent.id, Date.now() + 60_000]
      );
      const ledger = createAgentTokenLedgerRepository(on(role));
      const live = { realmId, now: Date.now(), ssoMaxLifespan: null };
      expect(
        await ledger.countLiveTreesOfAgents(live, [agent.id]),
        role
      ).toEqual(new Map([[agent.id, 1]]));
      await on(role).transaction(async (tx) => {
        expect(
          await createAgentsRepository(on(role)).lock(realmId, agent.id, tx),
          role
        ).toMatchObject({ id: agent.id, ownerUserId: userId });
        const tokens = createRefreshTokensRepository(on(role));
        expect(
          await createAuthorizationCodesRepository(
            on(role)
          ).invalidateForUserAndAgent(userId, agent.id, tx)
        ).toBe(0);
        await tokens.lockForRevocation(userId, tx);
        await tokens.lockClientsOfAgentForRevocation(userId, agent.id, tx);
        expect(
          await ledger.endTreesOfAgent(
            {
              realmId,
              agentId: agent.id,
              endedBy: `${role === 'api' ? 'user' : 'admin'}:${userId}`,
              reason: 'admin_revocation',
              at: Date.now(),
            },
            tx
          ),
          role
        ).toMatchObject({ trees: 1, nodes: 1 });
      });
      expect(
        (
          await ledger.listRevokedOfAgent({
            now: Date.now(),
            agent: { realmId, agentId: agent.id },
            limit: 10,
          })
        ).length,
        role
      ).toBeGreaterThan(0);
    }

    // The issue of a code for the agent, on `web`, locks it too.
    await on('web').transaction(async (tx) => {
      expect(
        await createAgentsRepository(on('web')).lock(realmId, agent.id, tx)
      ).toMatchObject({ id: agent.id });
    });

    // What the agent's page in the admin console reads of its live trees (#1730).
    const ofAgent = {
      realmId,
      agentId: agent.id,
      now: 1,
      ssoMaxLifespan: null,
    };
    await owner().query(
      `INSERT INTO agent_token_ledger
         (jti, tree_id, node_id, realm_id, user_id, agent_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
       VALUES (uuidv7(), uuidv7(), uuidv7(), $1, $2, $3, 'root', 'agent', '[]', '[]', 0, 1, 2)`,
      [realmId, userId, agent.id]
    );
    const adminLedger = createAgentTokenLedgerRepository(on('admin'));
    expect(
      await adminLedger.pageLiveTreesOfAgent(ofAgent, { limit: 10 })
    ).toMatchObject([{ clientId: 'agent', startedAt: 1, liveNodes: 1 }]);
    expect(await adminLedger.countLiveOfAgent(ofAgent)).toEqual({
      trees: 1,
      nodes: 1,
    });

    const calls = {
      agents_lock: `SELECT agents_lock('${realmId}', '${agent.id}')`,
      agent_trees_end: `SELECT * FROM agent_trees_end('${realmId}', '${agent.id}', 'system', 'admin_revocation', 1)`,
      agent_trees_count: `SELECT * FROM agent_trees_count('${realmId}', ARRAY['${agent.id}']::uuid[], 1, NULL)`,
      agent_tokens_revoked: `SELECT * FROM agent_tokens_revoked('${realmId}', '${agent.id}', 1, NULL, NULL, 1)`,
      agent_trees_live: `SELECT * FROM agent_trees_live('${realmId}', ARRAY['${agent.id}']::uuid[], 1, 1, NULL)`,
      agent_live_sessions: `SELECT * FROM agent_live_sessions('${realmId}', '${agent.id}', 1, NULL, NULL, NULL, 1)`,
      agent_live_totals: `SELECT * FROM agent_live_totals('${realmId}', '${agent.id}', 1, NULL)`,
    };
    for (const role of DATABASE_ROLES)
      for (const [name, statement] of Object.entries(calls)) {
        const may =
          name !== 'agent_trees_live' &&
          (role === 'admin' ||
            (role === 'api' && !name.startsWith('agent_live_')) ||
            (role === 'web' && name === 'agents_lock'));
        if (may) continue;
        expect(
          await sqlState(roleUser(role).query(statement)),
          `${role}: ${name}`
        ).toBe(DENIED);
      }
  });

  it('lets api and admin delete agents with their owner’s account alone, and never another’s (#1715)', async () => {
    const realmId = await seedRealm();
    const { rows: people } = await owner().query<{ id: string }>(
      'INSERT INTO users (realm_id) VALUES ($1), ($1), ($1) RETURNING id',
      [realmId]
    );
    const [person, subject, other] = people.map(({ id }) => id);
    const on = (role: DatabaseRole) =>
      drizzle(roleUser(role)) as unknown as Database;
    const agentOf = async (handle: string, ownerUserId: string | undefined) => {
      const agents = createAgentsRepository(on('api'));
      const agent = await agents.create(realmId, {
        handle,
        displayName: handle,
        ownerUserId: defined(ownerUserId),
      });
      if (typeof agent === 'string') throw new Error(agent);
      return agent;
    };
    const mine = await agentOf('mine', person);
    await agentOf('active', subject);
    const kept = await agentOf('kept', other);
    await createAgentsRepository(on('api')).update(
      realmId,
      mine.id,
      { active: false },
      1
    );

    // No statement and no function takes an agent by itself.
    for (const role of DATABASE_ROLES) {
      for (const statement of [
        `DELETE FROM agents WHERE id = '${kept.id}'`,
        `SELECT agents_delete_of_owner('${realmId}', '${defined(other)}')`,
        ...(role === 'admin'
          ? []
          : [`SELECT users_delete_account('${realmId}', '${defined(other)}')`]),
      ])
        expect(
          await sqlState(roleUser(role).query(statement)),
          `${role}: ${statement}`
        ).toBe(DENIED);
    }

    // What each role's deletion takes, with the locks it takes first.
    const users = (role: DatabaseRole) => createUsersRepository(on(role));
    for (const [role, how, id, deleted] of [
      // An active agent holds a person's own deletion off.
      ['api', 'deleteOwnAccount', subject, false],
      ['api', 'deleteOwnAccount', person, true],
      ['admin', 'deleteAccount', subject, true],
    ] as const)
      expect(
        await on(role).transaction(async (tx) => {
          await users(role).lockForDeletion(realmId, defined(id), tx);
          return users(role)[how](realmId, defined(id), tx);
        }),
        `${role}: ${how}`
      ).toBe(deleted);

    const { rows: left } = await owner().query(
      'SELECT handle FROM agents WHERE realm_id = $1',
      [realmId]
    );
    expect(left).toEqual([{ handle: 'kept' }]);
    const { rows: retired } = await owner().query(
      'SELECT handle FROM agent_handles_retired WHERE realm_id = $1 ORDER BY handle',
      [realmId]
    );
    expect(retired).toEqual([{ handle: 'active' }, { handle: 'mine' }]);
  });

  it('lets api keep the agents of a realm, web show one and admin see who owns one, and nothing more (#1654, #1664)', async () => {
    const realmId = await seedRealm();
    const { rows: users } = await owner().query<{ id: string }>(
      'INSERT INTO users (realm_id) VALUES ($1) RETURNING id',
      [realmId]
    );
    await owner().query(
      `INSERT INTO agent_handles_retired (realm_id, handle) VALUES ($1, 'gone')`,
      [realmId]
    );
    const on = (role: DatabaseRole) =>
      drizzle(roleUser(role)) as unknown as Database;
    const avatar = {
      width: 1,
      height: 1,
      image: Buffer.from('png'),
      sha256: 'a'.repeat(64),
    };

    // What the api role asks of the tables, on its own user.
    const agents = createAgentsRepository(on('api'));
    const avatars = createAgentAvatarsRepository(on('api'));
    const bindings = createAgentBindingsRepository(on('api'));
    const agent = await agents.create(realmId, {
      handle: 'release-bot',
      displayName: 'Release bot',
      ownerUserId: defined(users[0]).id,
    });
    if (agent === 'handle_taken') throw new Error('the handle was free');
    expect(
      await agents.update(realmId, agent.id, { handle: 'builder' }, 1)
    ).toMatchObject({ handle: 'builder', version: 2 });
    await avatars.put(realmId, agent.id, avatar, null);
    await avatars.put(realmId, agent.id, avatar, avatar.sha256);
    const binding = await bindings.create(realmId, agent.id, {
      platform: 'github',
      externalId: '1',
      upstreamId: null,
      externalLogin: 'release-bot[bot]',
      externalEmail: null,
      adapterRef: 'main',
      proof: {},
    });
    // The triggers read what the role may not: a retired handle and a binding
    // are seen whoever writes the agent.
    expect(await agents.update(realmId, agent.id, { handle: 'other' }, 2)).toBe(
      'handle_fixed'
    );
    expect(
      await agents.create(realmId, {
        handle: 'gone',
        displayName: 'Gone',
        ownerUserId: defined(users[0]).id,
      })
    ).toBe('handle_taken');

    // What the web role asks of them, on its own.
    expect(
      await createAgentsRepository(on('web')).findByHandle(realmId, 'builder')
    ).toMatchObject({ id: agent.id });
    // What the admin role asks before it deletes an account.
    expect(
      await createAgentsRepository(on('admin')).countByOwner(
        realmId,
        agent.ownerUserId
      )
    ).toBe(1);
    expect(
      await createAgentAvatarsRepository(on('web')).findImage(realmId, agent.id)
    ).toMatchObject({ sha256: avatar.sha256 });

    // What the admin role shows on the agent's page (#1730): of a binding, the public
    // name alone.
    const shown = createAgentAvatarsRepository(on('admin'));
    expect(await shown.findForAgents(realmId, [agent.id])).toMatchObject(
      new Map([[agent.id, { sha256: avatar.sha256, size: 3 }]])
    );
    expect(await shown.findImage(realmId, agent.id)).toMatchObject({
      sha256: avatar.sha256,
    });
    expect(
      await createAgentBindingsRepository(on('admin')).listPublicNames(
        realmId,
        agent.id
      )
    ).toEqual([{ platform: 'github', name: 'release-bot[bot]' }]);
    for (const column of [
      'id',
      'external_id',
      'upstream_id',
      'external_email',
      'adapter_ref',
      'proof',
      'bound_at',
    ])
      expect(
        await sqlState(
          roleUser('admin').query(`SELECT ${column} FROM agent_bindings`)
        ),
        column
      ).toBe(DENIED);

    expect(await avatars.delete(realmId, agent.id)).toMatchObject({ size: 3 });
    expect(await bindings.delete(realmId, agent.id, defined(binding).id)).toBe(
      true
    );

    // And nothing more: every other statement on the four tables is refused.
    const held: Readonly<
      Record<string, Readonly<Partial<Record<DatabaseRole, string>>>>
    > = {
      agents: {
        web: 'SELECT',
        api: 'SELECT INSERT UPDATE',
        admin: 'SELECT',
      },
      agent_avatars: {
        web: 'SELECT',
        api: 'SELECT INSERT UPDATE DELETE',
        admin: 'SELECT',
      },
      // admin: the columns of a public name alone, as above.
      agent_bindings: { api: 'SELECT INSERT DELETE', admin: 'SELECT' },
      agent_handles_retired: {},
    };
    const statements = {
      SELECT: (table: string) => `SELECT realm_id FROM ${table}`,
      INSERT: (table: string) => `INSERT INTO ${table} DEFAULT VALUES`,
      UPDATE: (table: string) => `UPDATE ${table} SET realm_id = realm_id`,
      DELETE: (table: string) => `DELETE FROM ${table}`,
    };
    for (const [table, roles] of Object.entries(held)) {
      for (const role of DATABASE_ROLES) {
        const privileges = roles[role]?.split(' ') ?? [];
        for (const [privilege, statement] of Object.entries(statements)) {
          if (privileges.includes(privilege)) continue;
          expect(
            await sqlState(roleUser(role).query(statement(table))),
            `${role}: ${privilege} ${table}`
          ).toBe(DENIED);
        }
      }
    }
  });

  it('gives the same grants when it runs again, and finds nothing to change', async () => {
    const users = Object.values(USERS);
    const before = await heldGrants(users);
    expect(before).toContainEqual({
      kind: 'table',
      object: 'public.realm_keys',
      grantee: USERS.signer,
      privilege: 'SELECT',
    });
    expect(
      before.filter((grant) => grant.object === 'public.realm_keys')
    ).toHaveLength(4);

    const report = await applyDatabaseUserGrants(target(), USERS);
    expect(report.users.map((grants) => grants.user)).toEqual(users);
    expect(await heldGrants(users)).toEqual(before);
    await expect(checkDatabaseUserGrants(target(), USERS)).resolves.toEqual([]);
  });

  it('lets no role user change the schema', async () => {
    for (const role of DATABASE_ROLES) {
      const user = roleUser(role);
      await expect(
        sqlState(user.query(`ALTER TABLE users ADD COLUMN forged integer`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(
          user.query(`ALTER TABLE realm_keys DISABLE ROW LEVEL SECURITY`)
        ),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`DROP TABLE audit_logs`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`DROP TABLE realm_keys`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`CREATE TABLE public.forged (id integer)`)),
        role
      ).resolves.toBe(DENIED);
      await expect(sqlState(user.query(`TRUNCATE events`)), role).resolves.toBe(
        DENIED
      );
      await expect(
        sqlState(user.query(`CREATE TABLE drizzle.forged (id integer)`)),
        role
      ).resolves.toBe(DENIED);
    }
  });

  it('lets no role user write, change or delete an audit_logs row', async () => {
    for (const role of DATABASE_ROLES) {
      const user = roleUser(role);
      await expect(
        sqlState(user.query(`INSERT INTO audit_logs DEFAULT VALUES`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`UPDATE audit_logs SET id = id`)),
        role
      ).resolves.toBe(DENIED);
      await expect(
        sqlState(user.query(`DELETE FROM audit_logs`)),
        role
      ).resolves.toBe(DENIED);
    }
  });

  it('lets every role user read the migrations journal its boot reads, and none write it', async () => {
    for (const role of DATABASE_ROLES) {
      const user = roleUser(role);
      const { rows } = await user.query<{ applied: number }>(
        `SELECT count(*)::int AS applied FROM drizzle.__drizzle_migrations`
      );
      expect(rows[0]?.applied, role).toBeGreaterThan(0);
      await expect(
        sqlState(user.query(`DELETE FROM drizzle.__drizzle_migrations`)),
        role
      ).resolves.toBe(DENIED);
    }
  });

  it('gives a user two roles share the grants of both', async () => {
    const shared = { ...USERS, web: FRONT, signer: FRONT };
    await applyDatabaseUserGrants(target(), shared);
    const front = as(FRONT);
    await expect(
      front.query(`SELECT count(*) FROM realm_keys`)
    ).resolves.toBeDefined();
    await expect(
      front.query(`SELECT count(*) FROM authorization_codes`)
    ).resolves.toBeDefined();
    // The users it did not name keep their grants: the web user still
    // cannot read the keys, and both assignments check clean.
    await expect(
      sqlState(roleUser('web').query(`SELECT * FROM realm_keys`))
    ).resolves.toBe(DENIED);
    await expect(checkDatabaseUserGrants(target(), shared)).resolves.toEqual(
      []
    );
    await expect(checkDatabaseUserGrants(target(), USERS)).resolves.toEqual([]);
  });

  describe('a run it refuses changes nothing', () => {
    async function expectRefused(
      users: DatabaseUserAssignment,
      problem: RegExp
    ): Promise<void> {
      const before = await heldGrants(Object.values(USERS));
      const refusal = applyDatabaseUserGrants(target(), users);
      await expect(refusal).rejects.toBeInstanceOf(DatabaseUserGrantsError);
      await expect(refusal).rejects.toMatchObject({
        problems: expect.arrayContaining([expect.stringMatching(problem)]),
      });
      expect(await heldGrants(Object.values(USERS))).toEqual(before);
    }

    it('refuses a user that does not exist, and the check reports it', async () => {
      await expectRefused(
        { ...USERS, delivery: 'qauth_nobody' },
        /qauth_nobody/
      );
      // The check returns the refusal instead of failing on the drift queries.
      await expect(
        checkDatabaseUserGrants(target(), {
          ...USERS,
          delivery: 'qauth_nobody',
        })
      ).resolves.toEqual([
        expect.stringMatching(/"qauth_nobody" does not exist/),
      ]);
    });

    it('refuses the owner of the tables, and a superuser', async () => {
      const { rows } = await owner().query<{ name: string }>(
        `SELECT current_user AS name`
      );
      await expectRefused(
        { ...USERS, web: defined(rows[0]).name },
        new RegExp(defined(rows[0]).name)
      );
      await owner().query(
        `CREATE ROLE qauth_root LOGIN SUPERUSER PASSWORD 'qauth_root'`
      );
      await expectRefused({ ...USERS, admin: 'qauth_root' }, /qauth_root/);
    });

    it('refuses a user that can SET ROLE to the signer’s user without inheriting it', async () => {
      await owner().query(
        `CREATE ROLE qauth_setrole LOGIN PASSWORD 'qauth_setrole'`
      );
      await owner().query(
        `GRANT ${USERS.signer} TO qauth_setrole WITH INHERIT FALSE`
      );
      await expectRefused(
        { ...USERS, web: 'qauth_setrole' },
        /holds SELECT on realm_keys/
      );
    });

    it('refuses a user with an attribute or a predefined role that reaches past the grants', async () => {
      await owner().query(
        `CREATE ROLE qauth_replica LOGIN REPLICATION PASSWORD 'qauth_replica'`
      );
      await expectRefused(
        { ...USERS, api: 'qauth_replica' },
        /qauth_replica.*REPLICATION/
      );
      await owner().query(
        `CREATE ROLE qauth_reader LOGIN PASSWORD 'qauth_reader'`
      );
      await owner().query(`GRANT pg_read_all_data TO qauth_reader`);
      await expectRefused(
        { ...USERS, api: 'qauth_reader' },
        /qauth_reader.*pg_read_all_data/
      );
    });

    it('refuses a SECURITY DEFINER function PUBLIC may execute, and a sequence a user holds', async () => {
      await owner().query(
        `CREATE FUNCTION public.forged_definer() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'`
      );
      try {
        await expectRefused(USERS, /PUBLIC may execute forged_definer\(\)/);
      } finally {
        await owner().query(`DROP FUNCTION public.forged_definer()`);
      }
      await owner().query(`CREATE SEQUENCE public.forged_sequence`);
      try {
        await owner().query(
          `GRANT USAGE ON SEQUENCE public.forged_sequence TO PUBLIC`
        );
        await expectRefused(USERS, /USAGE on the sequence forged_sequence/);
      } finally {
        await owner().query(`DROP SEQUENCE public.forged_sequence`);
      }
      await expect(checkDatabaseUserGrants(target(), USERS)).resolves.toEqual(
        []
      );
    });

    it('grants on public whatever search_path the owner sets, never on a same-named object elsewhere', async () => {
      // A schema ahead of public, with a function of the map's signature.
      await owner().query(`CREATE SCHEMA shadow`);
      await owner().query(
        `CREATE FUNCTION shadow.events_own_row(uuid) RETURNS boolean LANGUAGE sql AS 'SELECT true'`
      );
      await owner().query(
        `REVOKE ALL ON FUNCTION shadow.events_own_row(uuid) FROM PUBLIC`
      );
      const { rows } = await owner().query<{ name: string }>(
        `SELECT current_database() AS name`
      );
      const database = `"${defined(rows[0]).name}"`;
      await owner().query(
        `ALTER DATABASE ${database} SET search_path = shadow, public`
      );
      try {
        await applyDatabaseUserGrants(target(), USERS);
        const { rows: executable } = await owner().query<{
          shadow: boolean;
          public: boolean;
        }>(
          `SELECT has_function_privilege($1, 'shadow.events_own_row(uuid)', 'EXECUTE') AS shadow,
                  has_function_privilege($1, 'public.events_own_row(uuid)', 'EXECUTE') AS public`,
          [USERS.web]
        );
        expect(executable[0]).toEqual({ shadow: false, public: true });
        await expect(checkDatabaseUserGrants(target(), USERS)).resolves.toEqual(
          []
        );
      } finally {
        await owner().query(`ALTER DATABASE ${database} RESET search_path`);
        await owner().query(`DROP SCHEMA shadow CASCADE`);
      }
    });

    it('refuses grants PUBLIC holds beyond the map, and the check names them', async () => {
      await owner().query(`GRANT SELECT ON realm_keys TO PUBLIC`);
      try {
        await expectRefused(USERS, /holds SELECT on realm_keys/);
        const problems = await checkDatabaseUserGrants(target(), USERS);
        expect(problems).toContainEqual(
          expect.stringMatching(/"qauth_web".*SELECT on realm_keys/)
        );
      } finally {
        await owner().query(`REVOKE SELECT ON realm_keys FROM PUBLIC`);
      }
      await expect(checkDatabaseUserGrants(target(), USERS)).resolves.toEqual(
        []
      );
    });
  });

  it("lets api append an act-chain call's admin audit row through the functions alone, and reach nothing else of the log (#523)", async () => {
    if (!ctx) throw new Error('no ctx');
    const ownerDb = ctx.database.db;
    const name = `realm-${randomUUID()}`;
    const issuer = `https://${name}.example.test`;
    const realm = await createRealmsRepository(ownerDb).create({
      name,
      issuer,
    });
    const users = createUsersRepository(ownerDb);
    const user = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const admin = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const issuedAt = Date.now() - 1_000;
    const token = await ownerDb.transaction((tx) =>
      createAdminActSessionsRepository(ownerDb).create(tx, {
        realmId: realm.id,
        userId: user.id,
        adminRealmId: realm.id,
        adminUserId: admin.id,
        adminClientId: 'admin-console',
        approvalId: randomUUID(),
        operationId: 'users.actChainTokens.create',
        permissionIds: ['users.security'],
        tokenJti: randomUUID(),
        scopes: ['qauth:account:read'],
        createdAt: issuedAt,
        expiresAt: issuedAt + 10 * 60_000,
      })
    );

    // The account API's own repository, on its own user.
    const apiDb = drizzle(roleUser('api')) as unknown as Database;
    const audit = createAdminAuditLogRepository(apiDb);
    const appended = await apiDb.transaction((tx) =>
      audit.appendActChainCall(tx, {
        realmId: realm.id,
        tokenJti: token.tokenJti,
        actorId: admin.id,
        actorRealmId: realm.id,
        actChain: {
          sub: user.id,
          act: { sub: admin.id, iss: issuer, client_id: 'admin-console' },
        },
        operationId: 'account.consents.list',
        operationClass: 'read',
        outcome: 'succeeded',
        traceId: null,
      })
    );
    expect(appended).toMatchObject({
      realmId: realm.id,
      seq: 1,
      actorId: admin.id,
    });

    // It neither reads nor writes the log or its checkpoints itself.
    for (const statement of [
      'SELECT 1 FROM admin_audit_log',
      'SELECT 1 FROM admin_audit_log_checkpoints',
    ]) {
      expect(await sqlState(roleUser('api').query(statement)), statement).toBe(
        DENIED
      );
    }
    expect(
      await sqlState(
        roleUser('api').query(
          `INSERT INTO admin_audit_log (realm_id, seq, prev_hash, row_hash, actor_kind, actor_id,
             operation_id, operation_class, effects, outcome, approvals, created_at)
           VALUES ($1, 2, $2, $2, 'human_admin', $3, 'account.consents.list', 'read', '[]', 'succeeded', '[]', 0)`,
          [realm.id, appended.rowHash, admin.id]
        )
      )
    ).toBe(DENIED);
    // And no other role runs the functions, but the approval page's (#617),
    // which reads the head for its decisions' rows.
    for (const role of DATABASE_ROLES.filter(
      (role) => role !== 'api' && role !== 'web'
    )) {
      expect(
        await sqlState(
          roleUser(role).query(
            'SELECT * FROM admin_audit_act_chain_head($1::uuid)',
            [realm.id]
          )
        ),
        role
      ).toBe(DENIED);
    }
  });

  it('lets web decide an approval and append its audit row through the approval functions alone (#617)', async () => {
    if (!ctx) throw new Error('no ctx');
    const ownerDb = ctx.database.db;
    const name = `realm-${randomUUID()}`;
    const realm = await createRealmsRepository(ownerDb).create({
      name,
      issuer: `https://${name}.example.test`,
    });
    const users = createUsersRepository(ownerDb);
    const requester = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const approver = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const now = Date.now();
    const file = (approvalsRequired = 1) =>
      createAdminApprovalsRepository(ownerDb).create({
        realmId: realm.id,
        requesterKind: 'human',
        requesterRealmId: realm.id,
        requesterId: requester.id,
        operationId: 'keys.rotate',
        method: 'POST',
        params: { realmId: realm.id, secret: 'sealed' },
        query: {},
        display: {
          operation: 'keys.rotate',
          title: 'Rotate',
          fields: [],
          reason: null,
        },
        opHash: createHash('sha256').update(randomUUID()).digest(),
        nonce: randomBytes(32),
        reason: null,
        classification: {
          class: 'security',
          effects: ['key-custody'],
          permissions: ['keys.rotate'],
        },
        approvalsRequired,
        createdAt: now - 1_000,
        expiresAt: now + 300_000,
      });
    const given = await file();
    const declined = await file();
    const second = await file(2);

    const webDb = drizzle(roleUser('web')) as unknown as Database;
    const approvals = createAdminApprovalsRepository(webDb);
    const audit = createAdminAuditLogRepository(webDb);

    // An approver reads the approval without the request it binds or its nonce.
    const read = await approvals.findForApprover(realm.id, given.id);
    expect(read).toMatchObject({
      id: given.id,
      status: 'pending',
      opHash: given.opHash,
    });
    for (const member of ['method', 'params', 'query', 'nonce']) {
      expect(read).not.toHaveProperty(member);
    }

    // The requester's own approval, and its audit row, in one transaction.
    const approvedAt = Date.now();
    const appended = await webDb.transaction(async (tx) => {
      const updated = await approvals.addApprovalAsApprover(
        realm.id,
        given.id,
        {
          expectedCount: 0,
          entry: {
            approverRealmId: realm.id,
            approverId: requester.id,
            credentialId: 'credential-1',
            factor: 'test',
            approvedAt,
            approverCreatedBy: null,
          },
          now: approvedAt,
        },
        tx
      );
      expect(updated).toMatchObject({ status: 'approved' });
      return audit.appendApprovalDecision(tx, {
        realmId: realm.id,
        approvalId: given.id,
        actorId: requester.id,
        actorRealmId: realm.id,
        operationId: 'approvals.approve',
        outcome: 'succeeded',
        effects: ['key-custody'],
        requestDigest: given.opHash,
        diff: {
          change: {
            before: { id: given.id, status: 'pending', approvals: 0 },
            after: { id: given.id, status: 'approved', approvals: 1 },
          },
          annotations: {},
        },
        approvals: [
          {
            approverId: requester.id,
            credentialId: 'credential-1',
            approverCreatedBy: null,
            approvedAt,
          },
        ],
      });
    });
    expect(appended).toMatchObject({
      realmId: realm.id,
      seq: 1,
      actorId: requester.id,
    });
    expect(appended.requestDigest).toEqual(given.opHash);

    // The database holds web to what the rows decide: no approval from an
    // account it does not know, nor from one that holds no admin grant made
    // before the request, nor from a second account of a request that needs
    // only the requester's.
    const entryOf = (approverId: string) => ({
      expectedCount: 0,
      entry: {
        approverRealmId: realm.id,
        approverId,
        credentialId: 'credential-2',
        factor: 'test',
        approvedAt: Date.now(),
        approverCreatedBy: null,
      },
      now: Date.now(),
    });
    for (const [approval, approverId] of [
      [second.id, randomUUID()],
      [second.id, approver.id],
      [declined.id, approver.id],
    ] as const) {
      expect(
        await approvals.addApprovalAsApprover(
          realm.id,
          approval,
          entryOf(approverId)
        ),
        approverId
      ).toBeUndefined();
    }
    expect(
      (await approvals.findForApprover(realm.id, second.id))?.approvals
    ).toEqual([]);

    // A row that does not match the approval is not written: a decline of an
    // approval still pending.
    await expect(
      webDb.transaction((tx) =>
        audit.appendApprovalDecision(tx, {
          realmId: realm.id,
          approvalId: declined.id,
          actorId: approver.id,
          actorRealmId: realm.id,
          operationId: 'approvals.deny',
          outcome: 'succeeded',
          effects: ['key-custody'],
          requestDigest: declined.opHash,
        })
      )
    ).rejects.toThrow(/wrote no row/);
    await webDb.transaction(async (tx) => {
      expect(
        await approvals.denyAsApprover(
          realm.id,
          declined.id,
          { expectedCount: 0, now: Date.now() },
          tx
        )
      ).toMatchObject({ status: 'denied' });
      await audit.appendApprovalDecision(tx, {
        realmId: realm.id,
        approvalId: declined.id,
        actorId: approver.id,
        actorRealmId: realm.id,
        operationId: 'approvals.deny',
        outcome: 'succeeded',
        effects: ['key-custody'],
        requestDigest: declined.opHash,
      });
    });

    // It neither reads nor writes the approvals or the log itself.
    for (const statement of [
      'SELECT 1 FROM admin_approvals',
      `UPDATE admin_approvals SET status = 'denied'`,
      'SELECT 1 FROM admin_audit_log',
      'SELECT 1 FROM admin_audit_log_checkpoints',
    ]) {
      expect(await sqlState(roleUser('web').query(statement)), statement).toBe(
        DENIED
      );
    }
    // And no other role runs the approval functions.
    for (const role of DATABASE_ROLES.filter((role) => role !== 'web')) {
      expect(
        await sqlState(
          roleUser(role).query(
            'SELECT * FROM admin_approval_for_approver($1::uuid, $2::uuid)',
            [realm.id, given.id]
          )
        ),
        role
      ).toBe(DENIED);
    }
  });

  it("lets admin list, read, invite, rename and switch accounts through its reads and 0098's functions alone (#1322)", async () => {
    if (!ctx) throw new Error('no ctx');
    const ownerDb = ctx.database.db;
    const realmId = await seedRealm();
    const person = await createUsersRepository(ownerDb).create(
      { realmId },
      {
        providerType: 'password',
        externalSub: `${randomUUID()}@example.com`,
        credentialData: {
          password_hash: '$argon2id$hash',
          email_verified: true,
        },
      }
    );

    // The admin API's repositories, on its own user.
    const adminDb = drizzle(roleUser('admin')) as unknown as Database;
    const users = createUsersRepository(adminDb);
    const invited = await adminDb.transaction((tx) =>
      users.invite(
        realmId,
        {
          firstName: 'Ada',
          lastName: null,
          createdAt: Date.now(),
          invitation: {
            address: 'ada@example.com',
            tokenHash: createHash('sha256').update(randomBytes(32)).digest(),
            expiresAt: Date.now() + 86_400_000,
          },
        },
        tx
      )
    );
    // Every filter's subquery runs on the grants it holds.
    const page = await users.pageForAdmin(
      realmId,
      { limit: 10 },
      {
        search: 'example.com',
        enabled: true,
        attribute: { key: 'department', value: 'x' },
        roleId: randomUUID(),
        credentialType: 'password',
        createdAfter: 0,
        lastSignInBefore: Date.now(),
      }
    );
    expect(page).toEqual([]);
    expect(
      (
        await users.pageForAdmin(
          realmId,
          { limit: 10 },
          { search: 'example.com' }
        )
      )
        .map((row) => row.id)
        .sort()
    ).toEqual([person.id, invited.id].sort());
    expect(await users.findInvitations(realmId, [invited.id])).toHaveLength(1);
    expect(
      await createUserCredentialsRepository(adminDb).listSummariesByUserIds(
        realmId,
        [person.id]
      )
    ).toHaveLength(1);
    // Which accounts hold an imported hash, through a function: the role reads no hash (#1342).
    expect(
      await createUserCredentialsRepository(adminDb).findImportedHashFormats(
        realmId,
        [person.id]
      )
    ).toEqual(new Map());
    // The approval factor's reads in the approval list (#623).
    expect(
      await createUserCredentialsRepository(
        adminDb
      ).listIdentifiersByUserIdAndType(realmId, person.id, 'password')
    ).toHaveLength(1);
    expect(
      await createUserAttributesRepository(adminDb).listForAccount(
        realmId,
        person.id
      )
    ).toEqual([]);
    expect(
      await adminDb.transaction((tx) =>
        users.updateProfile(
          realmId,
          person.id,
          { firstName: 'P', lastName: null },
          tx
        )
      )
    ).toBe(true);
    expect(
      await adminDb.transaction(async (tx) => {
        expect(await users.lockForChange(realmId, person.id, tx)).toBe(true);
        return users.setEnabled(realmId, person.id, false, tx);
      })
    ).toBe(true);

    // Never a credential's data, nor a write of its own to an account or an invitation.
    for (const statement of [
      'SELECT credential_data FROM user_credentials',
      `INSERT INTO users (realm_id) VALUES ('${realmId}')`,
      `UPDATE users SET enabled = true WHERE id = '${person.id}'`,
      `UPDATE user_invitations SET used_at = created_at WHERE user_id = '${invited.id}'`,
      `DELETE FROM user_invitations WHERE user_id = '${invited.id}'`,
      `INSERT INTO user_attributes (user_id, source, attr_key, attr_value) VALUES ('${person.id}', 's', 'k', 'v')`,
    ]) {
      expect(
        await sqlState(roleUser('admin').query(statement)),
        statement
      ).toBe(DENIED);
    }
    // And no other role runs the functions.
    for (const role of DATABASE_ROLES.filter((role) => role !== 'admin')) {
      expect(
        await sqlState(
          roleUser(role).query(
            'SELECT * FROM users_set_enabled($1::uuid, $2::uuid, true)',
            [realmId, person.id]
          )
        ),
        role
      ).toBe(DENIED);
    }
  });

  it("lets admin write an account's profile values through 0113's function alone, and no other source's row (#697)", async () => {
    if (!ctx) throw new Error('no ctx');
    const ownerDb = ctx.database.db;
    const realmId = await seedRealm();
    const person = await createUsersRepository(ownerDb).create(
      { realmId },
      testPrimaryCredential()
    );
    const ownerAttributes = createUserAttributesRepository(ownerDb);
    await ownerAttributes.upsertMany(person.id, [
      {
        source: 'self_reported',
        attrKey: 'department',
        attrValue: 'ops',
        verified: false,
      },
      // What an import brought (#1343): the first edit replaces it, too.
      {
        source: 'imported',
        attrKey: 'department',
        attrValue: 'old',
        verified: false,
      },
      {
        source: 'self_reported',
        attrKey: 'email',
        attrValue: 'p@example.com',
        verified: false,
      },
      {
        source: 'oidc_example',
        attrKey: 'department',
        attrValue: 'idp',
        verified: false,
      },
    ]);
    const adminDb = drizzle(roleUser('admin')) as unknown as Database;
    const attributes = createUserAttributesRepository(adminDb);
    const rows = async () =>
      (await ownerAttributes.listForAccount(realmId, person.id)).map(
        ({ key, source, value, verified }) =>
          `${key} ${source} ${value} ${verified}`
      );

    // The admin's value replaces the person's, unverified; the upstream row stays.
    expect(
      await adminDb.transaction((tx) =>
        attributes.setProfileValue(
          realmId,
          person.id,
          'department',
          'admin_reported',
          'eng',
          tx
        )
      )
    ).toBe(true);
    expect(await rows()).toEqual([
      'department admin_reported eng false',
      'department oidc_example idp false',
      'email self_reported p@example.com false',
    ]);
    // Emptied: every profile row goes, no other.
    await ownerAttributes.upsertMany(person.id, [
      {
        source: 'imported',
        attrKey: 'department',
        attrValue: 'old',
        verified: false,
      },
    ]);
    expect(
      await adminDb.transaction((tx) =>
        attributes.setProfileValue(
          realmId,
          person.id,
          'department',
          'admin_reported',
          null,
          tx
        )
      )
    ).toBe(true);
    expect(await rows()).toEqual([
      'department oidc_example idp false',
      'email self_reported p@example.com false',
    ]);
    // Another realm's account is none of the realm's.
    expect(
      await adminDb.transaction((tx) =>
        attributes.setProfileValue(
          randomUUID(),
          person.id,
          'department',
          'admin_reported',
          'x',
          tx
        )
      )
    ).toBe(false);

    // Never another source, a server-set claim in any spelling, or a value past 255 characters.
    const call = (key: string, source: string, value: string | null) =>
      roleUser('admin').query(
        'SELECT * FROM user_attributes_set_profile_value($1::uuid, $2::uuid, $3, $4, $5, 1)',
        [realmId, person.id, key, source, value]
      );
    for (const [key, source, value] of [
      ['department', 'oidc_example', 'x'],
      ['department', 'wallet', 'x'],
      ['department', 'imported', 'x'],
      ['email', 'admin_reported', 'x'],
      ['emailVerified', 'admin_reported', 'true'],
      ['Sub', 'admin_reported', 'x'],
      ['clientId', 'admin_reported', 'x'],
      ['department', 'admin_reported', 'x'.repeat(256)],
      ['department', 'admin_reported', ''],
    ] as const) {
      expect(await sqlState(call(key, source, value)), `${key} ${source}`).toBe(
        '22023'
      );
    }
    expect(await rows()).toEqual([
      'department oidc_example idp false',
      'email self_reported p@example.com false',
    ]);
    // Nor a table write of its own.
    for (const statement of [
      `UPDATE user_attributes SET attr_value = 'x' WHERE user_id = '${person.id}'`,
      `DELETE FROM user_attributes WHERE user_id = '${person.id}'`,
    ]) {
      expect(
        await sqlState(roleUser('admin').query(statement)),
        statement
      ).toBe(DENIED);
    }
    // The person's own value at a sign-in or a registration (#1506), on `web`.
    const webDb = drizzle(roleUser('web')) as unknown as Database;
    const ownAttributes = createUserAttributesRepository(webDb);
    expect(
      await webDb.transaction((tx) =>
        ownAttributes.setProfileValue(
          realmId,
          person.id,
          'department',
          'self_reported',
          'ports',
          tx
        )
      )
    ).toBe(true);
    expect(await rows()).toContain('department self_reported ports false');
    // And through the account API (#698), on `api`, which reads the
    // account's groups beside it.
    const apiDb = drizzle(roleUser('api')) as unknown as Database;
    expect(
      await apiDb.transaction((tx) =>
        createUserAttributesRepository(apiDb).setProfileValue(
          realmId,
          person.id,
          'department',
          'self_reported',
          'docks',
          tx
        )
      )
    ).toBe(true);
    expect(await rows()).toContain('department self_reported docks false');
    const group = await createGroupsRepository(ownerDb).create(realmId, {
      name: 'Engineering',
      description: null,
      attributes: {},
      isDefault: false,
    });
    if (!group) throw new Error('no group');
    await createGroupsRepository(ownerDb).addMember(
      realmId,
      group.id,
      person.id
    );
    const readsGroups = createGroupsRepository(apiDb);
    expect(await readsGroups.listOfAccount(realmId, person.id, 200)).toEqual([
      { id: group.id, name: 'Engineering' },
    ]);
    expect(
      await readsGroups.listOfAccount(randomUUID(), person.id, 200)
    ).toEqual([]);
    // No other role runs the function.
    const writers: readonly string[] = ['admin', 'web', 'api'];
    for (const role of DATABASE_ROLES.filter(
      (role) => !writers.includes(role)
    )) {
      expect(
        await sqlState(
          roleUser(role).query(
            'SELECT * FROM user_attributes_set_profile_value($1::uuid, $2::uuid, $3, $4, $5, 1)',
            [realmId, person.id, 'department', 'self_reported', 'x']
          )
        ),
        role
      ).toBe(DENIED);
    }
  });

  it('lets every role keep its node in the list through the functions alone, and only its own (#499)', async () => {
    const node = {
      id: '00000000-0000-4000-8000-000000000499',
      roles: ['delivery'],
      digest: 'a'.repeat(64),
      keys: JSON.stringify({ JWT_ISSUER: 'b'.repeat(64) }),
    };
    const args = [node.id, node.roles, '0.3.0', node.digest, node.keys];
    try {
      // The table itself is no role's.
      for (const role of DATABASE_ROLES) {
        expect(
          await sqlState(
            roleUser(role).query('SELECT 1 FROM deployment_nodes')
          ),
          role
        ).toBe('42501');
      }
      expect(
        await sqlState(
          roleUser('web').query(
            `INSERT INTO deployment_nodes (node_id, roles, version, config_digest, config_keys, last_seen_at)
             VALUES (gen_random_uuid(), ARRAY['web'], '0.3.0', $1, '{}', 9000000000000000)`,
            [node.digest]
          )
        )
      ).toBe('42501');

      const { rows: registered } = await roleUser('delivery').query(
        'SELECT * FROM deployment_nodes_register($1::uuid, $2::text[], $3, $4, $5::jsonb, 120000)',
        args
      );
      expect(registered).toEqual([
        expect.objectContaining({
          node_id: node.id,
          registered_by: USERS.delivery,
        }),
      ]);
      const { rows: listed } = await roleUser('api').query(
        'SELECT node_id FROM deployment_nodes_live(120000)'
      );
      expect(listed).toEqual([{ node_id: node.id }]);

      // Another role's user neither marks it seen nor removes it.
      const heartbeat =
        'SELECT deployment_nodes_heartbeat($1::uuid, $2::text[], $3, $4, $5::jsonb, 0) AS seen';
      expect((await roleUser('web').query(heartbeat, args)).rows).toEqual([
        { seen: null },
      ]);
      expect(
        (
          await roleUser('web').query(
            'SELECT deployment_nodes_remove($1::uuid) AS removed',
            [node.id]
          )
        ).rows
      ).toEqual([{ removed: 0 }]);
      // Its own does.
      expect((await roleUser('delivery').query(heartbeat, args)).rows).toEqual([
        { seen: 'seen' },
      ]);
      expect(
        (
          await roleUser('delivery').query(
            'SELECT deployment_nodes_remove($1::uuid) AS removed',
            [node.id]
          )
        ).rows
      ).toEqual([{ removed: 1 }]);
      // A heartbeat writes a removed row again, never dated after now.
      expect(
        (
          await roleUser('delivery').query(
            'SELECT deployment_nodes_heartbeat($1::uuid, $2::text[], $3, $4, $5::jsonb, 9000000000000000) AS seen',
            args
          )
        ).rows
      ).toEqual([{ seen: 'restored' }]);
      const { rows: times } = await owner().query<{ future: boolean }>(
        `SELECT started_at > (extract(epoch FROM now()) * 1000)::bigint + 1000 AS future
           FROM deployment_nodes WHERE node_id = $1`,
        [node.id]
      );
      expect(times).toEqual([{ future: false }]);

      // A forged value is refused: an unknown role, a key digest that is none.
      expect(
        await sqlState(
          roleUser('web').query(
            'SELECT * FROM deployment_nodes_register(gen_random_uuid(), ARRAY[$1::text], $2, $3, $4::jsonb, 120000)',
            ['web\nset CONFIG_DIGEST_ROLLOUT', '0.3.0', node.digest, node.keys]
          )
        )
      ).toBe('23514');
      expect(
        await sqlState(
          roleUser('web').query(
            'SELECT * FROM deployment_nodes_register(gen_random_uuid(), ARRAY[$1::text], $2, $3, $4::jsonb, 120000)',
            [
              'web',
              '0.3.0',
              node.digest,
              JSON.stringify({ JWT_ISSUER: 'not a digest' }),
            ]
          )
        )
      ).toBe('23514');
    } finally {
      await owner().query('DELETE FROM deployment_nodes');
    }
  });
});
