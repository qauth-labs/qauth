/**
 * Seed-then-migrate test for migration 0109: where an authorization code was
 * issued (#664; ADR-017 Decision 10).
 *
 * Forward-only: a code created before the migration comes out of it
 * unchanged, issued via `authorize`. From then on the database keeps the
 * redirect flow's rules for every browser code: it names its redirect URI and
 * is PKCE-bound. A code of the authorization challenge endpoint names no
 * redirect URI, keeps a `challenge_redirect_uri` only for itself, and may
 * carry no challenge, and then no method either.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0108, then 0109, so a later migration cannot change
 * what this test sees.
 */
import { rmSync } from 'node:fs';

import {
  applyQauthMigrations,
  qauthMigrationsFolderWithFirst,
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

const MIGRATION_IDX = 109;
const REDIRECT_URI = 'https://app.example.com/cb';
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

describe('migration 0109 — where an authorization code was issued (seed-then-migrate)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool | undefined;
  let dockerUp = false;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 2 });
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !pool || !container) {
      testCtx.skip();
      return;
    }
    await pool.query(
      'DROP SCHEMA public CASCADE; CREATE SCHEMA public; DROP SCHEMA IF EXISTS drizzle CASCADE;'
    );
    await applyQauthMigrations(container.connectionString, before);
  });

  /** The pool; only called from a test that was not skipped. */
  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  /** Apply every migration through 0109. */
  async function migrate(): Promise<void> {
    if (!container) throw new Error('no container');
    await applyQauthMigrations(container.connectionString, through);
  }

  interface Seeded {
    userId: string;
    clientId: string;
    codeId: string;
  }

  /** A realm, a user, a client and a code minted for it, as 0108 left them. */
  async function seedCode(): Promise<Seeded> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    const {
      rows: [user],
    } = await db().query<{ id: string }>(
      `INSERT INTO users (realm_id) VALUES ($1) RETURNING id`,
      [defined(realm).id]
    );
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
       VALUES ($1, 'app', 'hash', 'App', $2::jsonb) RETURNING id`,
      [defined(realm).id, JSON.stringify([REDIRECT_URI])]
    );
    const {
      rows: [code],
    } = await db().query<{ id: string }>(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at)
       VALUES ('code-1', $1, $2, $3, $4, 1)
       RETURNING id`,
      [defined(client).id, defined(user).id, REDIRECT_URI, CHALLENGE]
    );
    return {
      userId: defined(user).id,
      clientId: defined(client).id,
      codeId: defined(code).id,
    };
  }

  /** The columns of a code a test may set; every other one takes its default. */
  interface CodeColumns {
    readonly issuedVia?: 'authorize' | 'authorization_challenge';
    readonly redirectUri: string | null;
    readonly challengeRedirectUri?: string | null;
    readonly codeChallenge: string | null;
    /** `S256` beside a challenge and NULL without one, as the mint writes, unless given. */
    readonly codeChallengeMethod?: 'S256' | null;
  }

  /** Insert a code with `columns`, naming `issued_via` only when it is given. */
  function insertCode(seeded: Seeded, code: string, columns: CodeColumns) {
    const named = columns.issuedVia === undefined ? '' : ', issued_via';
    const value = columns.issuedVia === undefined ? '' : ', $8';
    const method =
      columns.codeChallengeMethod === undefined
        ? columns.codeChallenge === null
          ? null
          : 'S256'
        : columns.codeChallengeMethod;
    return db().query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, challenge_redirect_uri, code_challenge,
          code_challenge_method, expires_at${named})
       VALUES ($1, $2, $3, $4, $5, $6, $7, 1${value})`,
      [
        code,
        seeded.clientId,
        seeded.userId,
        columns.redirectUri,
        columns.challengeRedirectUri ?? null,
        columns.codeChallenge,
        method,
        ...(columns.issuedVia === undefined ? [] : [columns.issuedVia]),
      ]
    );
  }

  it('leaves a code from before it as it was, issued via authorize', async () => {
    const seeded = await seedCode();
    const read = async () =>
      (
        await db().query('SELECT * FROM authorization_codes WHERE id = $1', [
          seeded.codeId,
        ])
      ).rows;
    const earlier = await read();

    await migrate();

    expect(await read()).toEqual([
      { ...earlier[0], issued_via: 'authorize', challenge_redirect_uri: null },
    ]);
  });

  it('adds issued_via with its default and challenge_redirect_uri, and relaxes redirect_uri, code_challenge and its method', async () => {
    await migrate();
    const { rows } = await db().query(
      `SELECT column_name, data_type, udt_name, is_nullable, column_default
       FROM information_schema.columns
       WHERE table_name = 'authorization_codes'
         AND column_name IN ('issued_via', 'challenge_redirect_uri', 'redirect_uri', 'code_challenge',
                             'code_challenge_method')
       ORDER BY column_name`
    );
    expect(rows).toEqual([
      {
        column_name: 'challenge_redirect_uri',
        data_type: 'text',
        udt_name: 'text',
        is_nullable: 'YES',
        column_default: null,
      },
      {
        column_name: 'code_challenge',
        data_type: 'text',
        udt_name: 'text',
        is_nullable: 'YES',
        column_default: null,
      },
      {
        column_name: 'code_challenge_method',
        data_type: 'USER-DEFINED',
        udt_name: 'code_challenge_method',
        is_nullable: 'YES',
        column_default: "'S256'::code_challenge_method",
      },
      {
        column_name: 'issued_via',
        data_type: 'USER-DEFINED',
        udt_name: 'authorization_code_issued_via',
        is_nullable: 'NO',
        column_default: "'authorize'::authorization_code_issued_via",
      },
      {
        column_name: 'redirect_uri',
        data_type: 'text',
        udt_name: 'text',
        is_nullable: 'YES',
        column_default: null,
      },
    ]);
  });

  it('keeps working for an insert that names none of the new columns, as the previous release writes', async () => {
    const seeded = await seedCode();
    await migrate();

    // Only the columns 0108 knew, as the mint before #664 names them.
    await db().query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, code_challenge_method,
          expires_at)
       VALUES ('code-old-release', $1, $2, $3, $4, 'S256', 1)`,
      [seeded.clientId, seeded.userId, REDIRECT_URI, CHALLENGE]
    );
    // And one that leaves the method to its default.
    await db().query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at)
       VALUES ('code-old-default', $1, $2, $3, $4, 1)`,
      [seeded.clientId, seeded.userId, REDIRECT_URI, CHALLENGE]
    );

    const { rows } = await db().query(
      `SELECT code, issued_via, challenge_redirect_uri, code_challenge_method FROM authorization_codes
       WHERE code IN ('code-old-release', 'code-old-default') ORDER BY code`
    );
    expect(rows).toEqual([
      {
        code: 'code-old-default',
        issued_via: 'authorize',
        challenge_redirect_uri: null,
        code_challenge_method: 'S256',
      },
      {
        code: 'code-old-release',
        issued_via: 'authorize',
        challenge_redirect_uri: null,
        code_challenge_method: 'S256',
      },
    ]);
  });

  it('stores challenge codes without a redirect URI, with or without a challenge and a challenge redirect URI', async () => {
    const seeded = await seedCode();
    await migrate();

    await insertCode(seeded, 'code-challenge', {
      issuedVia: 'authorization_challenge',
      redirectUri: null,
      codeChallenge: CHALLENGE,
    });
    await insertCode(seeded, 'code-challenge-redirect', {
      issuedVia: 'authorization_challenge',
      redirectUri: null,
      challengeRedirectUri: REDIRECT_URI,
      codeChallenge: CHALLENGE,
    });
    // A client whose operator set `pkce_required: false` (ADR-017 Decision 2).
    await insertCode(seeded, 'code-challenge-no-pkce', {
      issuedVia: 'authorization_challenge',
      redirectUri: null,
      codeChallenge: null,
    });

    const { rows } = await db().query(
      `SELECT code, redirect_uri, challenge_redirect_uri, code_challenge, code_challenge_method
       FROM authorization_codes WHERE issued_via = 'authorization_challenge' ORDER BY code`
    );
    expect(rows).toEqual([
      {
        code: 'code-challenge',
        redirect_uri: null,
        challenge_redirect_uri: null,
        code_challenge: CHALLENGE,
        code_challenge_method: 'S256',
      },
      {
        code: 'code-challenge-no-pkce',
        redirect_uri: null,
        challenge_redirect_uri: null,
        code_challenge: null,
        code_challenge_method: null,
      },
      {
        code: 'code-challenge-redirect',
        redirect_uri: null,
        challenge_redirect_uri: REDIRECT_URI,
        code_challenge: CHALLENGE,
        code_challenge_method: 'S256',
      },
    ]);
  });

  it.each([
    [
      'a challenge code with a redirect URI',
      {
        issuedVia: 'authorization_challenge',
        redirectUri: REDIRECT_URI,
        codeChallenge: CHALLENGE,
      },
      'authorization_codes_redirect_uri_issued_via',
    ],
    [
      'a browser code without a redirect URI',
      { issuedVia: 'authorize', redirectUri: null, codeChallenge: CHALLENGE },
      'authorization_codes_redirect_uri_issued_via',
    ],
    [
      'a browser code without a redirect URI, as a writer that names no issuer writes it',
      { redirectUri: null, codeChallenge: CHALLENGE },
      'authorization_codes_redirect_uri_issued_via',
    ],
    [
      'a browser code with a challenge redirect URI',
      {
        issuedVia: 'authorize',
        redirectUri: REDIRECT_URI,
        challengeRedirectUri: REDIRECT_URI,
        codeChallenge: CHALLENGE,
      },
      'authorization_codes_challenge_redirect_uri_challenge_only',
    ],
    [
      'a browser code without a PKCE challenge',
      {
        issuedVia: 'authorize',
        redirectUri: REDIRECT_URI,
        codeChallenge: null,
      },
      'authorization_codes_browser_code_pkce',
    ],
    [
      'a code without a challenge that names a method, as one that keeps the default',
      {
        issuedVia: 'authorization_challenge',
        redirectUri: null,
        codeChallenge: null,
        codeChallengeMethod: 'S256',
      },
      'authorization_codes_code_challenge_method_paired',
    ],
    [
      'a code with a challenge and no method',
      {
        issuedVia: 'authorization_challenge',
        redirectUri: null,
        codeChallenge: CHALLENGE,
        codeChallengeMethod: null,
      },
      'authorization_codes_code_challenge_method_paired',
    ],
  ] as const)('refuses %s', async (_name, columns, constraint) => {
    const seeded = await seedCode();
    await migrate();

    await expect(insertCode(seeded, 'code-bad', columns)).rejects.toMatchObject(
      {
        code: '23514',
        constraint,
      }
    );
  });

  it('refuses an issuer the type does not know', async () => {
    const seeded = await seedCode();
    await migrate();

    await expect(
      db().query(
        `INSERT INTO authorization_codes
           (code, oauth_client_id, user_id, code_challenge, expires_at, issued_via)
         VALUES ('code-unknown', $1, $2, $3, 1, 'device')`,
        [seeded.clientId, seeded.userId, CHALLENGE]
      )
    ).rejects.toMatchObject({ code: '22P02' });
  });
});
