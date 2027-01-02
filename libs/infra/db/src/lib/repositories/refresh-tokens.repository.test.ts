import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { TreeRule } from '../../types';
import type { DbClient } from '../db';
import { createRefreshTokensRepository } from './refresh-tokens.repository';

/**
 * SQL-shape tests for the refresh-token rotation lock (ANT-2026-2UN56MXQ).
 *
 * A bulk revocation is one `UPDATE ... WHERE revoked = false`. Under READ
 * COMMITTED, one that starts while a rotation is in flight blocks on the
 * parent, finds it revoked once the rotation commits, and never sees the child
 * the rotation inserted. Rotation and the bulk revocations therefore share a
 * per-user advisory lock: shared for rotation, exclusive for revocation, taken
 * before the UPDATE and held to the end of the transaction.
 *
 * These assert the statements the repository emits, without Docker. The
 * container-backed suite (`repositories.integration.test.ts`) runs the actual
 * race against Postgres.
 */

/** An insert that returns the row it wrote: the client answers it with one row of no values. */
const INSERT_RETURNING = /^insert\b[\s\S]*\breturning\b/i;

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records queries instead of running them. */
function createRecordingDb(): { db: DbClient; queries: CapturedQuery[] } {
  const queries: CapturedQuery[] = [];
  const client = {
    query: (
      config: { text?: string; values?: unknown[] } | string,
      values?: unknown[]
    ) => {
      const text = typeof config === 'string' ? config : (config.text ?? '');
      const params =
        typeof config === 'string'
          ? (values ?? [])
          : (config.values ?? values ?? []);
      queries.push({ text, values: params });
      const rows = INSERT_RETURNING.test(text) ? [[]] : [];
      return Promise.resolve({
        rows,
        rowCount: rows.length,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

const texts = (queries: CapturedQuery[]) =>
  queries.map((q) => q.text.toLowerCase());

const USER_ID = '0192f1c4-1111-7000-8000-000000000001';
const CLIENT_ID = '0192f1c4-2222-7000-8000-000000000002';
const CODE_ID = '0192f1c4-3333-7000-8000-000000000003';
const REALM_ID = '0192f1c4-4444-7000-8000-000000000004';
const FAMILY_ID = '0192f1c4-5555-7000-8000-000000000005';

describe('refresh-token rotation lock', () => {
  it('rotation (revokeIfActive) takes the shared lock on the token owner before its UPDATE', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeIfActive(
      'token-1',
      'rotated',
      db
    );

    const sql = texts(queries);
    const lock = sql.findIndex((t) =>
      t.includes('pg_advisory_xact_lock_shared(')
    );
    const update = sql.findIndex((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(lock).toBeGreaterThanOrEqual(0);
    expect(update).toBeGreaterThan(lock);
    // Keyed on the owner of the token being rotated, read from the row.
    expect(sql[lock]).toContain('"user_id"');
    expect(queries[lock]?.values).toContain('token-1');
  });

  it.each([
    [
      'revokeFamily',
      (repo: ReturnType<typeof createRefreshTokensRepository>) =>
        repo.revokeFamily('family-1', 'replay_detected'),
    ],
    [
      'revokeFamilyByAuthorizationCode',
      (repo: ReturnType<typeof createRefreshTokensRepository>) =>
        repo.revokeFamilyByAuthorizationCode(CODE_ID, 'code_replay'),
    ],
    [
      'revokeAllForUser',
      (repo: ReturnType<typeof createRefreshTokensRepository>) =>
        repo.revokeAllForUser(USER_ID, 'logout', { trees: 'end' }),
    ],
    [
      'revokeAllForUserAndClient',
      (repo: ReturnType<typeof createRefreshTokensRepository>) =>
        repo.revokeAllForUserAndClient(USER_ID, CLIENT_ID, 'consent_revoked'),
    ],
    [
      'revokeFamilyOfClient',
      (repo: ReturnType<typeof createRefreshTokensRepository>) =>
        repo.revokeFamilyOfClient(
          REALM_ID,
          CLIENT_ID,
          FAMILY_ID,
          'client_owner'
        ),
    ],
    [
      'revokeClientFamiliesOfSignIn',
      (repo: ReturnType<typeof createRefreshTokensRepository>) =>
        repo.revokeClientFamiliesOfSignIn(
          USER_ID,
          CLIENT_ID,
          { sessionId: CODE_ID, authTime: 1_700_000_000_000 },
          'admin'
        ),
    ],
  ] as const)(
    '%s takes the exclusive lock before its UPDATE, inside a transaction',
    async (_name, revoke) => {
      const { db, queries } = createRecordingDb();

      await revoke(createRefreshTokensRepository(db));

      const sql = texts(queries);
      const begin = sql.indexOf('begin');
      const lock = sql.findIndex((t) => /pg_advisory_xact_lock\(/.test(t));
      const update = sql.findIndex((t) =>
        t.startsWith('update "refresh_tokens"')
      );
      const commit = sql.indexOf('commit');
      // A transaction-scoped lock taken in autocommit would be released before
      // the UPDATE runs, so the repository opens a transaction when the caller
      // passes none.
      expect(begin).toBeGreaterThanOrEqual(0);
      expect(lock).toBeGreaterThan(begin);
      expect(update).toBeGreaterThan(lock);
      expect(commit).toBeGreaterThan(update);
      expect(sql.some((t) => t.includes('pg_advisory_xact_lock_shared('))).toBe(
        false
      );
    }
  );

  it('revokeFamilyByAuthorizationCode keys the lock on the owner of the token the code started', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeFamilyByAuthorizationCode(
      CODE_ID,
      'code_replay'
    );

    const sql = texts(queries);
    const lock = sql.findIndex((t) => /pg_advisory_xact_lock\(/.test(t));
    const family = sql.findIndex((t) => t.startsWith('select "family_id"'));
    const update = sql.findIndex((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(sql[lock]).toContain('"user_id"');
    expect(sql[lock]).toContain('"authorization_code_id"');
    expect(queries[lock]?.values).toContain(CODE_ID);
    // The family is named under the lock, before the UPDATE.
    expect(family).toBeGreaterThan(lock);
    expect(update).toBeGreaterThan(family);
    expect(queries[family]?.values).toContain(CODE_ID);
    // The whole family, found through the token that carries the link.
    expect(sql[update]).toContain('"family_id" in (select "family_id"');
    expect(queries[update]?.values).toContain(CODE_ID);
  });

  it("uses the caller's transaction when one is passed", async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeAllForUserAndClient(
      USER_ID,
      CLIENT_ID,
      'consent_revoked',
      db
    );

    const sql = texts(queries);
    expect(sql).not.toContain('begin');
    const lock = sql.findIndex((t) => /pg_advisory_xact_lock\(/.test(t));
    const update = sql.findIndex((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(lock).toBeGreaterThanOrEqual(0);
    expect(update).toBeGreaterThan(lock);
  });

  it('keys rotation and revocation on the same canonical user id', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createRefreshTokensRepository(db);

    await repo.revokeIfActive('token-1', 'rotated', db);
    await repo.revokeAllForUser(USER_ID, 'logout', { trees: 'end' });

    // Both hash the id as a uuid rendered to text, so an id string spelled
    // differently (upper case) cannot land on a different lock. (Rotation
    // also takes its client's lock, #631, which has its own namespace.)
    const locks = texts(queries).filter(
      (t) =>
        t.includes('pg_advisory_xact_lock') &&
        !t.includes('qauth:client-tokens:')
    );
    expect(locks).toHaveLength(2);
    for (const lock of locks) {
      expect(lock).toContain('::uuid::text');
    }
  });
});

// #631: removing a client's first-party profile revokes every token of the
// client. One lock keyed on the client, shared by every rotation and insert of
// the client's tokens and exclusive for that revocation, replaces a lock per
// token holder, which would fill Postgres's shared lock table.
describe('the client token lock (#631)', () => {
  const CLIENT_KEY = "'qauth:client-tokens:'";

  it('rotation takes the client lock shared, after the user lock and before its UPDATE', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeIfActive(
      'token-1',
      'rotated',
      db
    );

    const sql = texts(queries);
    const userLock = sql.findIndex(
      (t) =>
        t.includes('pg_advisory_xact_lock_shared(') && !t.includes(CLIENT_KEY)
    );
    const clientLock = sql.findIndex(
      (t) =>
        t.includes('pg_advisory_xact_lock_shared(') && t.includes(CLIENT_KEY)
    );
    const update = sql.findIndex((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(userLock).toBeGreaterThanOrEqual(0);
    expect(clientLock).toBeGreaterThan(userLock);
    expect(update).toBeGreaterThan(clientLock);
    // Keyed on the client of the token being rotated, read from the row.
    expect(sql[clientLock]).toContain('"oauth_client_id"');
    expect(sql[clientLock]).toContain('::uuid::text');
    expect(queries[clientLock]?.values).toContain('token-1');
  });

  it('every insert takes the client lock shared first, in a transaction it opens when given none', async () => {
    const token = {
      userId: USER_ID,
      oauthClientId: CLIENT_ID,
      tokenHash: 'h'.repeat(64),
      familyCreatedAt: 1,
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: null,
      amr: null,
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      expiresAt: 2,
      scopes: [],
    };
    const own = createRecordingDb();
    await createRefreshTokensRepository(own.db).create(token);
    const ownSql = texts(own.queries);
    const begin = ownSql.indexOf('begin');
    const lock = ownSql.findIndex((t) =>
      t.includes('pg_advisory_xact_lock_shared(')
    );
    const insert = ownSql.findIndex((t) =>
      t.startsWith('insert into "refresh_tokens"')
    );
    const commit = ownSql.indexOf('commit');
    expect(begin).toBeGreaterThanOrEqual(0);
    expect(lock).toBeGreaterThan(begin);
    expect(insert).toBeGreaterThan(lock);
    expect(commit).toBeGreaterThan(insert);
    expect(ownSql[lock]).toContain(CLIENT_KEY);
    expect(own.queries[lock]?.values).toContain(CLIENT_ID);

    const caller = createRecordingDb();
    await createRefreshTokensRepository(caller.db).create(token, caller.db);
    const callerSql = texts(caller.queries);
    expect(callerSql).not.toContain('begin');
    expect(callerSql[0]).toContain(CLIENT_KEY);
    expect(callerSql[1]?.startsWith('insert into "refresh_tokens"')).toBe(true);
  });

  it('revokeAllForClient takes only the client lock, exclusive, before its UPDATE', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeAllForClient(
      CLIENT_ID,
      'first_party_profile_removed'
    );

    const sql = texts(queries);
    const begin = sql.indexOf('begin');
    const locks = sql.filter((t) => t.includes('pg_advisory_xact_lock'));
    const lock = sql.findIndex((t) => /pg_advisory_xact_lock\(/.test(t));
    const update = sql.findIndex((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    const commit = sql.indexOf('commit');
    // One lock, however many users hold the client's tokens.
    expect(locks).toHaveLength(1);
    expect(sql[lock]).toContain(CLIENT_KEY);
    expect(queries[lock]?.values).toContain(CLIENT_ID);
    expect(begin).toBeGreaterThanOrEqual(0);
    expect(lock).toBeGreaterThan(begin);
    expect(update).toBeGreaterThan(lock);
    expect(commit).toBeGreaterThan(update);
    expect(sql[update]).toContain('"oauth_client_id" =');
    expect(sql[update]).toContain('"revoked" =');
  });
});

describe('the realm family sweep of emergency key retirement (#551)', () => {
  const CLIENT_KEY = "'qauth:client-tokens:'";
  const REALM_KEY = "'qauth:realm-tokens:'";
  const REALM_ID = '0192f1c4-4444-7000-8000-000000000004';

  it("takes the realm's token lock, exclusive and once, before its one UPDATE", async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeFamiliesOfRealmActiveSince(
      REALM_ID,
      1_800_000_000_000,
      'key_retired'
    );

    const sql = texts(queries);
    expect(sql[0]).toBe('begin');
    // One lock, however many clients the realm has: never one per client.
    expect(sql.filter((t) => t.includes('pg_advisory'))).toHaveLength(1);
    // A realm's tokens may need longer than a request's statement (#1548).
    expect(sql[1]).toContain('set_config(name');
    expect(sql[2]).toMatch(/pg_advisory_xact_lock\(/);
    expect(sql[2]).toContain(REALM_KEY);
    expect(sql[2]).not.toContain(CLIENT_KEY);
    expect(queries[2]?.values).toContain(REALM_ID);
    expect(sql[3]?.startsWith('update "refresh_tokens"')).toBe(true);
    // The realm's clients by a subquery, not a list of their ids.
    expect(sql[3]).toContain(
      'from "oauth_clients" where "oauth_clients"."realm_id" ='
    );
    expect(sql[3]).toContain('"created_at" >=');
    expect(sql[3]).toContain('"last_used_at" >=');
    expect(sql[4]).toBe('commit');
    expect(sql).toHaveLength(5);
  });

  it('takes every family of the realm for no moment', async () => {
    const { db, queries } = createRecordingDb();
    await createRefreshTokensRepository(db).revokeFamiliesOfRealmActiveSince(
      REALM_ID,
      null,
      'key_retired'
    );
    const update = texts(queries).find((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(update).not.toContain('"created_at" >=');
  });

  it('revokes what a sign-in from before a realm-wide sign-out opened while it ran, under the same lock (#1510)', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeFamiliesOpenedDuringSignOut(
      REALM_ID,
      { startedSince: 1_800_000_000_000, signedInThrough: 1_800_000_005_000 },
      'admin_signed_out'
    );

    const sql = texts(queries);
    expect(sql[2]).toMatch(/pg_advisory_xact_lock\(/);
    expect(sql[2]).toContain(REALM_KEY);
    expect(sql[3]?.startsWith('update "refresh_tokens"')).toBe(true);
    expect(sql[3]).toContain(
      'from "oauth_clients" where "oauth_clients"."realm_id" ='
    );
    expect(sql[3]).toContain('"family_created_at" >=');
    expect(sql[3]).toContain('"auth_time" <=');
    // A family that names no sign-in goes with the session it is linked to.
    expect(sql[3]).toContain('"auth_time" is null and exists (select 1 from');
    expect(sql[3]).toContain('"sessions"."revoked_at" is not null');
    expect(queries[3]?.values).toEqual(
      expect.arrayContaining([1_800_000_000_000, 1_800_000_005_000])
    );
    expect(sql).toHaveLength(5);
  });

  it("counts the realm's live families used since a time, every one without it (#1510)", async () => {
    const { db, queries } = createRecordingDb();
    const repository = createRefreshTokensRepository(db);

    expect(
      await repository.countFamiliesOfRealmActiveSince(REALM_ID, 7, 9)
    ).toBe(0);
    await repository.countFamiliesOfRealmActiveSince(REALM_ID, null, 9);

    const [since, every] = texts(queries).filter((t) =>
      t.includes('count(distinct')
    );
    expect(since).toContain('count(distinct "refresh_tokens"."family_id")');
    expect(since).toContain('"oauth_clients"."realm_id" = $1');
    expect(since).toContain('exists (select 1 from "refresh_tokens" "touched"');
    expect(every).not.toContain('exists');
  });

  it("makes every issue and rotation hold its realm's token lock shared, with its client's", async () => {
    const rotation = createRecordingDb();
    await createRefreshTokensRepository(rotation.db).revokeIfActive(
      'token-1',
      'rotated',
      rotation.db
    );
    const insert = createRecordingDb();
    await createRefreshTokensRepository(insert.db).create(
      {
        userId: USER_ID,
        oauthClientId: CLIENT_ID,
        tokenHash: 'h'.repeat(64),
        familyCreatedAt: 1,
        familySessionExpiresAt: null,
        consentBasis: 'user' as const,
        authTime: null,
        amr: null,
        upstream: null,
        treeId: null,
        grantedAud: null,
        authorizationDetails: null,
        agentId: null,
        expiresAt: 2,
        scopes: [],
      },
      insert.db
    );
    for (const { queries } of [rotation, insert]) {
      const lock = texts(queries).find((t) => t.includes(CLIENT_KEY));
      expect(lock).toContain(REALM_KEY);
      expect(lock?.match(/pg_advisory_xact_lock_shared\(/g)).toHaveLength(2);
      // The realm is the client's, read from its row.
      expect(lock).toContain('"oauth_clients"."realm_id"');
    }
  });
});

describe('refresh-token purge', () => {
  it('deletes an expired token only when no token of its family is live', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).deleteExpired();

    // In a transaction whose statement limit it raised (#1548).
    const sql = texts(queries);
    expect(sql).toHaveLength(4);
    expect(sql[1]).toContain('set_config(name');
    const statement = defined(sql[2]);
    expect(statement.startsWith('delete from "refresh_tokens"')).toBe(true);
    // The family test is correlated on family_id and asks for a live row,
    // so a rotated token outlives its own expiry while its family is live.
    expect(statement).toMatch(
      /not exists \(select 1 from "refresh_tokens" "live"/
    );
    expect(statement).toContain(
      '"live"."family_id" = "refresh_tokens"."family_id"'
    );
    expect(statement).toContain('"live"."expires_at" >=');
    const [before, after] = defined(queries[2]).values;
    expect(before).toBe(after);
  });
});

describe('the refresh families of a logout-only session (#1144)', () => {
  const FAMILY_ID = '0192f1c4-4444-7000-8000-000000000004';
  const SESSION_ID = '0192f1c4-5555-7000-8000-000000000005';
  const row = {
    userId: USER_ID,
    oauthClientId: CLIENT_ID,
    tokenHash: 'a'.repeat(64),
    familyId: FAMILY_ID,
    familyCreatedAt: 1_700_000_000_000,
    familySessionExpiresAt: null,
    consentBasis: 'user' as const,
    authTime: null,
    amr: null,
    upstream: null,
    treeId: null,
    grantedAud: null,
    authorizationDetails: null,
    agentId: null,
    expiresAt: 1_700_086_400_000,
  };

  it('links a family’s first token to its code’s session, when that is a logout-only one', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db)
      .create({ ...row, authorizationCodeId: CODE_ID }, db)
      .catch(() => undefined);

    const sql = texts(queries);
    const insert = sql.findIndex((t) =>
      t.startsWith('insert into "refresh_tokens"')
    );
    const link = sql.findIndex((t) =>
      t.trim().startsWith('insert into "session_refresh_families"')
    );
    expect(link).toBeGreaterThan(insert);
    // Through the code's session, and only for a session no browser holds.
    expect(sql[link]).toContain(
      'join "sessions" on "sessions"."id" = "authorization_codes"."session_id"'
    );
    expect(sql[link]).toContain('"authorization_codes"."id" = $');
    expect(sql[link]).toContain(`"sessions"."kind" <> 'browser'`);
    expect(sql[link]).toContain('on conflict do nothing');
    expect(queries[link]?.values).toEqual(
      expect.arrayContaining([FAMILY_ID, CODE_ID])
    );
    // The refresh row itself names no session (#549).
    expect(JSON.stringify(defined(queries[insert]).values)).not.toContain(
      SESSION_ID
    );
  });

  it('links an administrative family to its code’s session whatever its kind (#958)', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db)
      .create(
        {
          ...row,
          consentBasis: 'administrative',
          authorizationCodeId: CODE_ID,
        },
        db
      )
      .catch(() => undefined);

    const link = texts(queries).find((t) =>
      t.trim().startsWith('insert into "session_refresh_families"')
    );
    expect(link).toContain(
      'join "sessions" on "sessions"."id" = "authorization_codes"."session_id"'
    );
    expect(link).toContain('"authorization_codes"."id" = $');
    // A browser session too: the refresh grant reads the link to end the family.
    expect(link).not.toContain('"sessions"."kind"');
  });

  it('reads the session a family is linked to, in the realm only (#958)', async () => {
    const REALM_ID = '0192f1c4-6666-7000-8000-000000000006';
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db)
      .findFamilySession(REALM_ID, FAMILY_ID, db)
      .catch(() => undefined);

    const [select] = texts(queries);
    expect(select).toContain(
      'from "session_refresh_families" inner join "sessions" on "sessions"."id" = "session_refresh_families"."session_id"'
    );
    expect(select).toContain('"session_refresh_families"."family_id" = $');
    expect(select).toContain('"sessions"."realm_id" = $');
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([FAMILY_ID, REALM_ID])
    );
  });

  it('links nothing for a rotation, which no code started', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db)
      .create({ ...row }, db)
      .catch(() => undefined);

    expect(
      texts(queries).some((t) => t.includes('session_refresh_families'))
    ).toBe(false);
  });

  it('revokes the user’s families the session’s links name, and no one else’s', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeFamiliesOfSession(
      USER_ID,
      SESSION_ID,
      'session_ended',
      { trees: 'end' },
      db
    );

    const update = texts(queries).find((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(update).toContain('"refresh_tokens"."user_id" = $');
    expect(update).toContain(
      '"refresh_tokens"."family_id" in (select "family_id" from "session_refresh_families" where "session_refresh_families"."session_id" = $'
    );
  });
});

// ADR-014 decision 1 (#1726): a person who signs out keeps their agents.
describe('the trees a sweep of a person’s tokens spares', () => {
  const SPARED =
    '("refresh_tokens"."tree_id" is null or not exists (select 1 from "oauth_clients" where ("oauth_clients"."id" = "refresh_tokens"."oauth_client_id" and "oauth_clients"."is_agent" = $';
  type Repository = ReturnType<typeof createRefreshTokensRepository>;

  it.each([
    [
      'revokeAllForUser',
      (repo: Repository, rule: TreeRule) =>
        repo.revokeAllForUser(USER_ID, 'logout', rule),
    ],
    [
      'revokeFamiliesOfSignIns',
      (repo: Repository, rule: TreeRule) =>
        repo.revokeFamiliesOfSignIns(
          USER_ID,
          [1_700_000_000_000],
          'session_ended',
          rule
        ),
    ],
    [
      'revokeFamiliesOfSession',
      (repo: Repository, rule: TreeRule) =>
        repo.revokeFamiliesOfSession(
          USER_ID,
          '0192f1c4-5555-7000-8000-000000000005',
          'session_ended',
          rule
        ),
    ],
  ] as const)(
    '%s leaves out the tokens of an agent’s tree, and with `end` none',
    async (_name, revoke) => {
      const updateUnder = async (rule: TreeRule) => {
        const { db, queries } = createRecordingDb();
        await revoke(createRefreshTokensRepository(db), rule);
        return texts(queries).find((t) =>
          t.startsWith('update "refresh_tokens"')
        );
      };

      expect(await updateUnder({ trees: 'spare' })).toContain(SPARED);
      const ending = await updateUnder({ trees: 'end' });
      expect(ending).toContain('"refresh_tokens"."user_id" = $');
      expect(ending).not.toContain('oauth_clients');
      expect(ending).not.toContain('tree_id');
    }
  );
});

describe("a client's refresh families (#625)", () => {
  it('lists only live families of the client in the realm, newest first, and never a token or its hash', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).pageLiveFamiliesOfClient(
      REALM_ID,
      CLIENT_ID,
      {
        limit: 21,
        after: { at: 1_700_000_000_000, id: FAMILY_ID },
      }
    );

    const [select] = texts(queries);
    expect(select).toMatch(
      /^select distinct on \("refresh_tokens"\."family_created_at", "refresh_tokens"\."family_id"\)/
    );
    expect(select).toContain('inner join "oauth_clients"');
    expect(select).toContain('"oauth_clients"."realm_id" = $');
    expect(select).toContain('"refresh_tokens"."oauth_client_id" = $');
    expect(select).toContain('"refresh_tokens"."revoked" = $');
    expect(select).toContain('"refresh_tokens"."expires_at" > $');
    expect(select).toContain(
      'order by "refresh_tokens"."family_created_at" desc, "refresh_tokens"."family_id" desc'
    );
    // What it reads of a token: never `token_hash`; `previous_token_hash`
    // only as whether it is set.
    expect(select).not.toContain('"token_hash"');
    expect(select).toContain(
      '("refresh_tokens"."previous_token_hash" is not null)'
    );
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([
        REALM_ID,
        CLIENT_ID,
        1_700_000_000_000,
        FAMILY_ID,
        21,
      ])
    );
  });

  it('revokes one family only of the client and only of a client of the realm', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeFamilyOfClient(
      REALM_ID,
      CLIENT_ID,
      FAMILY_ID,
      'client_owner'
    );

    const update = texts(queries).find((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(update).toContain('"refresh_tokens"."family_id" = $');
    expect(update).toContain('"refresh_tokens"."oauth_client_id" = $');
    expect(update).toContain(
      '"refresh_tokens"."oauth_client_id" in (select "id" from "oauth_clients" where ("oauth_clients"."id" = $'
    );
    expect(update).toContain('"oauth_clients"."realm_id" = $');
    // An expired family is over already: only a live token is revoked.
    expect(update).toContain('"refresh_tokens"."expires_at" > $');
  });

  it("revokes the client's families of one sign-in, by its auth_time or its session's links", async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeClientFamiliesOfSignIn(
      USER_ID,
      CLIENT_ID,
      { sessionId: CODE_ID, authTime: 1_700_000_000_000 },
      'admin'
    );

    const update = texts(queries).find((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(update).toContain('"refresh_tokens"."user_id" = $');
    expect(update).toContain('"refresh_tokens"."oauth_client_id" = $');
    expect(update).toContain('"refresh_tokens"."auth_time" = $');
    expect(update).toContain('from "session_refresh_families"');
  });

  it('finds the families of a sign-in with no auth_time by its links alone', async () => {
    const { db, queries } = createRecordingDb();

    await createRefreshTokensRepository(db).revokeClientFamiliesOfSignIn(
      USER_ID,
      CLIENT_ID,
      { sessionId: CODE_ID, authTime: null },
      'admin'
    );

    const update = texts(queries).find((t) =>
      t.startsWith('update "refresh_tokens"')
    );
    expect(update).not.toContain('"auth_time"');
    expect(update).toContain('from "session_refresh_families"');
  });
});
