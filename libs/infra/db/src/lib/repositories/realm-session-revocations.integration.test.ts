/**
 * Real-Postgres integration tests for what the admin API reads and writes to
 * show a realm's keys and to sign a whole realm out (issue #1510, migration
 * 0127).
 *
 * What only a database can prove: the record of a sign-out counts what it
 * covers, moves with each batch under its row's lock, completes once and is
 * taken over when no batch moves it; a page of a realm's live and ended
 * sessions; the codes and refresh families a realm-wide sign-out ends, and
 * the ones it leaves; and a role holding only the admin role's grants reads
 * the keys and the logout deliveries through the two functions, no key
 * material, and no row of `realm_keys` or `events` directly.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { NewSession } from '../../types';
import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import type { DbClient } from '../db';
import { createAuthorizationCodesRepository } from './authorization-codes.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createRealmKeysRepository } from './realm-keys.repository';
import { createRealmPublicKeysRepository } from './realm-public-keys.repository';
import {
  createRealmSessionRevocationsRepository,
  type StartRealmSessionRevocationInput,
} from './realm-session-revocations.repository';
import { createRefreshTokensRepository } from './refresh-tokens.repository';
import { createSessionsRepository } from './sessions.repository';

const HOUR = 3_600_000;
const KEYS_METADATA = '"realm_keys_metadata"(uuid)';
const LOGOUT_DELIVERIES = '"session_logout_deliveries"(uuid, uuid[])';

describe('a realm’s keys and its sign-out (#1510, real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    // A container of its own: a case below creates a role, which is
    // cluster-wide and outlives the database.
    ctx = await setupIntegrationDb({ privateContainer: true });
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function database() {
    if (!ctx) throw new Error('no ctx');
    return ctx.database;
  }

  const revocations = () =>
    createRealmSessionRevocationsRepository(database().db);
  const sessions = () => createSessionsRepository(database().db);
  const tokens = () => createRefreshTokensRepository(database().db);
  const codes = () => createAuthorizationCodesRepository(database().db);

  async function one(
    statement: string,
    params: unknown[] = []
  ): Promise<string> {
    const { rows } = await database().pool.query(statement, params);
    return rows[0].id as string;
  }

  const seedRealm = () =>
    one(`INSERT INTO realms (name) VALUES ($1) RETURNING id`, [
      `realm-${randomUUID()}`,
    ]);
  const seedUser = (realmId: string) =>
    one(`INSERT INTO users (realm_id) VALUES ($1) RETURNING id`, [realmId]);
  const seedClient = (
    realmId: string,
    clientId = `client-${randomUUID()}`,
    logoutUri?: string
  ) =>
    one(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris,
          backchannel_logout_uri, backchannel_logout_uri_source)
       VALUES ($1, $2, 'h', 'app', '["https://app.example.com/cb"]', $3::text,
          CASE WHEN $3::text IS NULL THEN NULL ELSE 'client' END)
       RETURNING id`,
      [realmId, clientId, logoutUri ?? null]
    );

  function session(
    realmId: string,
    userId: string,
    overrides: Partial<NewSession> = {}
  ) {
    const now = Date.now();
    return {
      realmId,
      userId,
      authTime: now,
      amr: ['pwd'],
      expiresAt: now + HOUR,
      ...overrides,
    };
  }

  function signOut(
    realmId: string,
    overrides: Partial<StartRealmSessionRevocationInput> = {}
  ): StartRealmSessionRevocationInput {
    return {
      realmId,
      reason: 'admin',
      activeSince: null,
      seenSince: null,
      createdThrough: Date.now() + 5_000,
      requestedBy: { type: 'user', id: 'admin-1' },
      families: 2,
      ...overrides,
    };
  }

  describe('the sign-in an approval was given in', () => {
    const SKEW = 5_000;
    const at = Date.now() - HOUR;

    it('is ended by a sign-out that covers it, and in its realm alone', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const covers = (signedInAt: number, usedAt: number, realmId = realm) =>
        revocations().coversSignIn(realmId, { signedInAt, usedAt }, SKEW);
      expect(await covers(at - HOUR, at)).toBe(false);

      await revocations().start(signOut(realm, { createdThrough: at }));
      expect(await covers(at - HOUR, at - 60_000)).toBe(true);
      // Approved in a session the running sign-out had not reached yet.
      expect(await covers(at - HOUR, at + 60_000)).toBe(true);
      // Signed in again since.
      expect(await covers(at + 1, at + 60_000)).toBe(false);
      expect(await covers(at - HOUR, at - 60_000, other)).toBe(false);
    });

    it('is ended by one bounded in time too, and stays when it was used after one completed', async () => {
      const realm = await seedRealm();
      const started = await revocations().start(
        signOut(realm, { createdThrough: at, activeSince: at - 60_000 })
      );
      const covers = (usedAt: number) =>
        revocations().coversSignIn(
          realm,
          { signedInAt: at - HOUR, usedAt },
          SKEW
        );
      // The session may have been used since the bound, after the approval.
      expect(await covers(at - 120_000)).toBe(true);
      expect(await covers(at - 60_000)).toBe(true);

      await database().db.transaction((tx) =>
        revocations().complete(realm, started.id, { families: 0 }, tx)
      );
      const completed = await revocations().find(realm, started.id);
      const finishedAt = completed?.finishedAt ?? 0;
      expect(await covers(finishedAt + SKEW)).toBe(true);
      expect(await covers(finishedAt + SKEW + 1)).toBe(false);
    });
  });

  describe('the record of a sign-out', () => {
    it('counts the sessions it covers as it starts, in its realm alone', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const now = Date.now();
      await sessions().create(
        session(realm, user, { createdAt: now - HOUR, lastSeenAt: now })
      );
      const idle = session(realm, user, {
        createdAt: now - 3 * HOUR,
        lastSeenAt: now - 2 * HOUR,
      });
      await sessions().create(idle);
      await sessions().create(session(realm, user, { createdAt: now + HOUR }));
      const ended = await sessions().create(
        session(realm, user, { createdAt: now - HOUR })
      );
      await sessions().revoke(realm, ended.id, 'sign_out');
      await sessions().create(
        session(other, await seedUser(other), { createdAt: now - HOUR })
      );

      const every = await revocations().start(signOut(realm));
      expect(every).toMatchObject({
        realmId: realm,
        reason: 'admin',
        retiredKid: null,
        state: 'running',
        total: 2,
        ended: 0,
        families: 2,
        cursor: null,
        finishedAt: null,
        requestedBy: { type: 'user', id: 'admin-1' },
      });
      const since = await revocations().start(
        signOut(realm, {
          reason: 'key_retired',
          retiredKid: 'kid-1',
          activeSince: now - HOUR,
          seenSince: now - HOUR,
        })
      );
      expect(since).toMatchObject({
        total: 1,
        retiredKid: 'kid-1',
        activeSince: now - HOUR,
      });

      expect(await revocations().find(realm, every.id)).toEqual(every);
      expect(await revocations().find(other, every.id)).toBeUndefined();
    });

    it('refuses a retirement without its key, and an admin’s sign-out with one', async () => {
      const realm = await seedRealm();
      await expect(
        revocations().start(signOut(realm, { reason: 'key_retired' }))
      ).rejects.toThrow();
      await expect(
        revocations().start(signOut(realm, { retiredKid: 'kid-1' }))
      ).rejects.toThrow();
    });

    it('moves with each batch and completes once', async () => {
      const realm = await seedRealm();
      const { id } = await revocations().start(signOut(realm));
      const cursor = randomUUID();
      await database().db.transaction(async (tx) => {
        expect(await revocations().lockRunning(realm, id, tx)).toMatchObject({
          id,
          ended: 0,
        });
        await revocations().advance(realm, id, { ended: 3, cursor }, tx);
      });
      expect(await revocations().find(realm, id)).toMatchObject({
        ended: 3,
        cursor,
      });
      await database().db.transaction(async (tx) => {
        await revocations().complete(realm, id, { families: 4 }, tx);
      });
      const done = await revocations().find(realm, id);
      expect(done).toMatchObject({
        state: 'completed',
        ended: 3,
        families: 6,
        cursor: null,
      });
      expect(done?.finishedAt).toEqual(expect.any(Number));
      // Nothing moves a completed one.
      await database().db.transaction(async (tx) => {
        expect(await revocations().lockRunning(realm, id, tx)).toBeUndefined();
        await revocations().advance(realm, id, { ended: 1, cursor: null }, tx);
        await revocations().complete(realm, id, { families: 1 }, tx);
      });
      expect(await revocations().find(realm, id)).toEqual(done);
    });

    it('is taken over once no batch moved it for a while, by one node', async () => {
      const realm = await seedRealm();
      const moving = await revocations().start(signOut(realm));
      const stopped = await revocations().start(signOut(realm));
      const done = await revocations().start(signOut(realm));
      await database().db.transaction((tx) =>
        revocations().complete(realm, done.id, { families: 0 }, tx)
      );
      await database().pool.query(
        `UPDATE realm_session_revocations SET updated_at = updated_at - 120000 WHERE id = ANY ($1)`,
        [[stopped.id, done.id]]
      );

      expect(
        (await revocations().takeOverIdle(60_000, 10)).map((row) => row.id)
      ).toEqual([stopped.id]);
      expect(await revocations().takeOverIdle(60_000, 10)).toEqual([]);
      expect(await revocations().find(realm, moving.id)).toEqual(moving);
    });
  });

  describe('the sessions of a realm', () => {
    it('pages the live ones newest first and counts them, and the ended ones by their end', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const [ada, bob] = [await seedUser(realm), await seedUser(realm)];
      const now = Date.now();
      const old = await sessions().create(
        session(realm, ada, {
          createdAt: now - 3 * HOUR,
          lastSeenAt: now - 2 * HOUR,
        })
      );
      const recent = await sessions().create(
        session(realm, bob, { createdAt: now - HOUR })
      );
      // Past its end, but not marked ended yet: neither live nor listed as ended.
      await sessions().create(session(realm, ada, { expiresAt: now - 1 }));
      const first = await sessions().create(session(realm, ada));
      const second = await sessions().create(session(realm, bob));
      await sessions().revoke(realm, first.id, 'sign_out');
      await database().pool.query(
        `UPDATE sessions SET revoked_at = $2 WHERE id = $1`,
        [first.id, now - 60_000]
      );
      await sessions().revoke(realm, second.id, 'admin');
      const live = { now, defaultMaxLifespanMs: 24 * HOUR };

      const page = await sessions().listLiveForRealm(realm, {
        ...live,
        limit: 1,
      });
      expect(page.map((row) => row.session.id)).toEqual([recent.id]);
      const rest = await sessions().listLiveForRealm(realm, {
        ...live,
        limit: 10,
        after: { createdAt: recent.createdAt, id: recent.id },
      });
      expect(rest.map((row) => row.session.id)).toEqual([old.id]);
      expect(await sessions().countLiveForRealm(realm, live)).toBe(2);
      expect(
        await sessions().countLiveForRealm(realm, {
          ...live,
          activeSince: now - 90 * 60_000,
        })
      ).toBe(1);

      const ended = await sessions().listEndedForRealm(realm, { limit: 1 });
      expect(ended.map((row) => row.id)).toEqual([second.id]);
      const before = await sessions().listEndedForRealm(realm, {
        limit: 10,
        after: {
          revokedAt: defined(ended[0]).revokedAt as number,
          id: defined(ended[0]).id,
        },
      });
      expect(before.map((row) => row.id)).toEqual([first.id]);

      expect(
        await sessions().listLiveForRealm(other, { ...live, limit: 10 })
      ).toEqual([]);
      expect(await sessions().listEndedForRealm(other, { limit: 10 })).toEqual(
        []
      );
      expect(await sessions().countLiveForRealm(other, live)).toBe(0);
    });
  });

  describe('the tokens a realm-wide sign-out ends', () => {
    const family = (
      clientId: string,
      userId: string,
      times: {
        familyCreatedAt: number;
        authTime: number | null;
        expiresAt?: number;
      }
    ) =>
      tokens().create({
        userId,
        oauthClientId: clientId,
        tokenHash: randomUUID().replaceAll('-', '').repeat(2),
        familySessionExpiresAt: null,
        consentBasis: 'user',
        amr: null,
        upstream: null,
        treeId: null,
        grantedAud: null,
        authorizationDetails: null,
        agentId: null,
        scopes: [],
        expiresAt: Date.now() + HOUR,
        createdAt: times.familyCreatedAt,
        ...times,
      });

    async function revokedReason(id: string): Promise<string | null> {
      const { rows } = await database().pool.query(
        `SELECT revoked_reason FROM refresh_tokens WHERE id = $1`,
        [id]
      );
      return rows[0].revoked_reason as string | null;
    }

    it('spends the realm’s unredeemed codes, or those minted since a time', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const now = Date.now();
      const code = async (realmId: string, createdAt: number) =>
        one(
          `INSERT INTO authorization_codes
             (code, oauth_client_id, user_id, redirect_uri, code_challenge, code_challenge_method, expires_at, created_at)
           VALUES ($1, $2, $3, 'https://app.example.com/cb', 'c', 'S256', $4, $5) RETURNING id`,
          [
            randomUUID(),
            await seedClient(realmId),
            await seedUser(realmId),
            now + HOUR,
            createdAt,
          ]
        );
      await code(realm, now - 2_000);
      const fresh = await code(realm, now);
      await code(other, now);

      expect(await codes().invalidateForRealm(realm, now - 1_000)).toBe(1);
      const { rows } = await database().pool.query(
        `SELECT used FROM authorization_codes WHERE id = $1`,
        [fresh]
      );
      expect(rows[0].used).toBe(true);
      expect(await codes().invalidateForRealm(realm, null)).toBe(1);
      expect(await codes().invalidateForRealm(other, null)).toBe(1);
    });

    it('finds the logout-only session a family leaves with no live token, never a browser’s', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const now = Date.now();
      const linkedTo = async (sessionId: string) => {
        const row = await family(client, user, {
          familyCreatedAt: now,
          authTime: null,
        });
        await database().pool.query(
          `INSERT INTO session_refresh_families (session_id, family_id) VALUES ($1, $2)`,
          [sessionId, row.familyId]
        );
        return row.familyId;
      };
      const appSignIn = await sessions().create(
        session(realm, user, { kind: 'app_sign_in' })
      );
      const first = await linkedTo(appSignIn.id);
      const second = await linkedTo(appSignIn.id);
      const browser = await sessions().create(session(realm, user));
      const ofBrowser = await linkedTo(browser.id);
      const leftBy = (familyId: string, realmId = realm) =>
        tokens().findLogoutOnlySessionLeftBy(realmId, familyId);

      await tokens().revokeFamily(first, 'client_revocation');
      await expect(leftBy(first)).resolves.toBeUndefined();
      await tokens().revokeFamily(second, 'client_revocation');
      await tokens().revokeFamily(ofBrowser, 'client_revocation');
      await expect(leftBy(first)).resolves.toEqual({
        id: appSignIn.id,
        userId: user,
      });
      await expect(leftBy(first, other)).resolves.toBeUndefined();
      await expect(leftBy(ofBrowser)).resolves.toBeUndefined();
      await sessions().revoke(realm, appSignIn.id, 'sign_out');
      await expect(leftBy(first)).resolves.toBeUndefined();
    });

    it('ends what an earlier sign-in opened while it ran, and nothing else', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const started = Date.now();
      const run = { startedSince: started, signedInThrough: started };
      const opened = await family(client, user, {
        familyCreatedAt: started + 10,
        authTime: started - HOUR,
      });
      const signedInAfter = await family(client, user, {
        familyCreatedAt: started + 10,
        authTime: started + 5,
      });
      const before = await family(client, user, {
        familyCreatedAt: started - HOUR,
        authTime: started - HOUR,
      });
      // A sign-up's or a reset's, which names no sign-in: it goes with the
      // logout-only session it is linked to, once that ended.
      const linked = async (createdAt: number, ended: boolean) => {
        const row = await family(client, user, {
          familyCreatedAt: started + 10,
          authTime: null,
        });
        const behind = await sessions().create(
          session(realm, user, { createdAt })
        );
        if (ended) await sessions().revoke(realm, behind.id, 'admin');
        await database().pool.query(
          `INSERT INTO session_refresh_families (session_id, family_id) VALUES ($1, $2)`,
          [behind.id, row.familyId]
        );
        return row;
      };
      const signedUpBefore = await linked(started - 1_000, true);
      const signedUpAfter = await linked(started + 1_000, true);
      const stillLive = await linked(started - 1_000, false);
      const noSession = await family(client, user, {
        familyCreatedAt: started + 10,
        authTime: null,
      });
      const elsewhere = await family(
        await seedClient(other),
        await seedUser(other),
        {
          familyCreatedAt: started + 10,
          authTime: started - HOUR,
        }
      );

      expect(
        await tokens().revokeFamiliesOpenedDuringSignOut(realm, run, 'why')
      ).toEqual({
        families: 2,
        tokens: 2,
      });
      for (const gone of [opened, signedUpBefore]) {
        expect(await revokedReason(gone.id)).toBe('why');
      }
      for (const kept of [
        signedInAfter,
        before,
        signedUpAfter,
        stillLive,
        noSession,
        elsewhere,
      ]) {
        expect(await revokedReason(kept.id)).toBeNull();
      }
    });

    it('counts the live families used since a time', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const now = Date.now();
      await family(client, user, {
        familyCreatedAt: now - 2 * HOUR,
        authTime: null,
      });
      await family(client, user, { familyCreatedAt: now, authTime: null });
      await family(client, user, {
        familyCreatedAt: now,
        authTime: null,
        expiresAt: now - 1,
      });
      const revoked = await family(client, user, {
        familyCreatedAt: now,
        authTime: null,
      });
      await tokens().revoke(revoked.id);

      expect(
        await tokens().countFamiliesOfRealmActiveSince(realm, null, now)
      ).toBe(2);
      expect(
        await tokens().countFamiliesOfRealmActiveSince(realm, now - HOUR, now)
      ).toBe(1);
      expect(
        await tokens().countFamiliesOfRealmActiveSince(
          await seedRealm(),
          null,
          now
        )
      ).toBe(0);
    });
  });

  describe('as the admin role', () => {
    const role = 'qauth_admin_1510';
    let reader: Pool | undefined;

    beforeAll(async () => {
      if (!dockerUp || !ctx) return;
      await ctx.database.pool.query(
        `CREATE ROLE ${role} LOGIN PASSWORD '${role}'`
      );
      await ctx.database.pool.query(`GRANT USAGE ON SCHEMA public TO ${role}`);
      for (const fn of [KEYS_METADATA, LOGOUT_DELIVERIES]) {
        expect(FUNCTION_GRANTS[fn]).toEqual(['admin']);
        await ctx.database.pool.query(
          `GRANT EXECUTE ON FUNCTION ${fn} TO ${role}`
        );
      }
      expect(TABLE_GRANTS['realm_keys']?.admin).toBeUndefined();
      const url = new URL(ctx.connectionString);
      url.username = role;
      url.password = role;
      reader = new Pool({ connectionString: url.toString(), max: 1 });
    });

    afterAll(async () => {
      await reader?.end();
    });

    function asAdmin(): DbClient {
      if (!reader) throw new Error('no reader pool');
      return drizzle(reader) as unknown as DbClient;
    }

    it('reads what each key of the realm is, and neither its material nor what wraps it', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const key = (realmId: string, purpose: string, overrides = {}) =>
        createRealmKeysRepository(database().db).create({
          key: {
            realmId,
            purpose,
            algorithm: 'EdDSA',
            kid: `kid-${randomUUID()}`,
            status: 'active',
            ciphertext: Buffer.from('secret-material'),
            iv: Buffer.alloc(12, 7),
            wrappedDek: Buffer.alloc(40, 9),
            kekRef: '0123456789abcdef',
            aadVersion: 1,
            createdAt: 1_000,
            ...overrides,
          },
        });
      const signing = await key(realm, 'token_signing', {
        publishAt: 2_000,
        activateAt: 3_000,
      });
      const cookie = await key(realm, 'cookie_hmac', { algorithm: 'HS256' });
      await key(other, 'token_signing');

      const listed =
        await createRealmPublicKeysRepository(asAdmin()).listMetadata(realm);
      expect(listed).toEqual([
        {
          kid: cookie.kid,
          purpose: 'cookie_hmac',
          scopeId: null,
          algorithm: 'HS256',
          status: 'active',
          pairId: null,
          createdAt: 1_000,
          publishAt: null,
          activateAt: null,
          retireAt: null,
          unpublishAt: null,
          compromisedAt: null,
        },
        expect.objectContaining({
          kid: signing.kid,
          purpose: 'token_signing',
          publishAt: 2_000,
          activateAt: 3_000,
        }),
      ]);

      // 42501 = insufficient_privilege: the function is all the role has.
      for (const column of ['*', 'kid', 'ciphertext', 'wrapped_dek']) {
        await expect(
          reader?.query(`SELECT ${column} FROM realm_keys`),
          column
        ).rejects.toMatchObject({ code: '42501' });
      }
    });

    it('reads which clients an ended session was told to, and where each delivery stands', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const told = await seedClient(
        realm,
        'told',
        'https://told.example.com/logout'
      );
      const waiting = await seedClient(
        realm,
        'waiting',
        'https://waiting.example.com/logout'
      );
      const silent = await seedClient(realm, 'silent');
      const ended = await sessions().create(session(realm, user));
      const live = await sessions().create(session(realm, user));
      for (const [sid, client] of [
        [ended.id, told],
        [ended.id, waiting],
        [ended.id, silent],
        [live.id, told],
      ]) {
        await database().pool.query(
          `INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)`,
          [sid, client]
        );
      }
      await sessions().revoke(realm, ended.id, 'admin');
      await database().pool.query(
        `INSERT INTO event_deliveries
           (destination_kind, destination_id, event_id, realm_id, event_xid, event_seq, event_time,
            status, attempt_count, next_attempt_at, last_status_code, last_error_class, finished_at)
         SELECT 'backchannel_logout', $2, id, realm_id, xid, seq, time, 'failed', 4, 5, 503, 'http_status', 6
           FROM events WHERE realm_id = $1 AND client_id = 'told'`,
        [realm, told]
      );

      const read = (realmId: string, ids: readonly string[]) =>
        createSessionsRepository(asAdmin()).listLogoutDeliveries(realmId, ids);
      const deliveries = await read(realm, [ended.id, live.id]);
      expect(deliveries).toEqual(
        expect.arrayContaining([
          {
            sessionId: ended.id,
            clientId: 'told',
            queuedAt: expect.any(Number),
            delivery: {
              status: 'failed',
              attempts: 4,
              nextAttemptAt: 5,
              lastStatusCode: 503,
              lastErrorClass: 'http_status',
              finishedAt: 6,
            },
          },
          {
            sessionId: ended.id,
            clientId: 'waiting',
            queuedAt: expect.any(Number),
            delivery: null,
          },
        ])
      );
      // Not the client with no logout URI, and nothing of the live session.
      expect(deliveries).toHaveLength(2);
      expect(await read(other, [ended.id])).toEqual([]);

      await expect(
        reader?.query('SELECT id FROM events')
      ).rejects.toMatchObject({
        code: '42501',
      });
    });
  });
});
