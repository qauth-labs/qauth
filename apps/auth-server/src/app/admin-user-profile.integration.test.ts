import { safeParseRealmFile } from '@qauth-labs/realm-file';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { DEFAULT_DISPLAY_NAME_FIELD } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * A REALM'S USER PROFILE SCHEMA AND ITS ACCOUNTS' VALUES (#697), against a
 * real Postgres and Redis, on the admin listener:
 *
 * 1. The schema is the realm policy group `userProfile`: the realm
 *    representation and the realm file carry it, and a field named after a
 *    claim the server sets is refused.
 * 2. An admin edits the fields whose editor is admin through `users.update`,
 *    and is refused a field the person edits; the person's path is refused
 *    a field an admin edits.
 * 3. Removing a field from the schema keeps the values stored for it, and a
 *    field added again under its name reads them.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const MERGE_PATCH = 'application/merge-patch+json';

const DEPARTMENT = {
  name: 'department',
  label: 'Department',
  help: null,
  type: 'choice',
  required: true,
  editor: 'admin',
  validators: [
    {
      kind: 'options',
      options: [
        { value: 'eng', label: 'Engineering' },
        { value: 'ops', label: 'Operations' },
      ],
    },
  ],
} as const;

const NICKNAME = {
  name: 'nickname',
  label: 'Nickname',
  help: 'What the team calls you.',
  type: 'text',
  required: false,
  editor: 'user',
  validators: [{ kind: 'length', min: 2, max: 32 }],
} as const;

interface ProfileFieldBody {
  name: string;
  value: string | null;
  source: string | null;
}

interface AccountBody {
  id: string;
  attributes: {
    key: string;
    source: string;
    value: string;
    verified: boolean;
  }[];
  profile: ProfileFieldBody[];
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

describe('the user profile schema and its values (#697, real containers)', () => {
  let booted: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** An editor of the default realm: its token. */
  async function editorToken(): Promise<string> {
    const realm = await defaultRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'editor' },
      targetRealmId: realm.id,
      createdBy: null,
    });
    return signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: WRITE_SCOPES,
    });
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const usersPath = (realmId: string) => `${realmPath(realmId)}/users`;
  const accountPath = (realmId: string, userId: string) =>
    `${usersPath(realmId)}/${userId}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, url)), ...headers },
      ...(payload === undefined
        ? {}
        : typeof payload === 'string'
          ? { payload }
          : { payload: payload as Record<string, unknown> }),
    });
  }

  /** Set the realm's profile schema through the policy update, against its current ETag. */
  async function setSchema(
    realmId: string,
    token: string,
    fields: readonly unknown[]
  ) {
    const read = await send('GET', realmPath(realmId), token);
    expect(read.statusCode, read.body).toBe(200);
    return send(
      'PATCH',
      `${realmPath(realmId)}/policies`,
      token,
      JSON.stringify({ userProfile: { fields } }),
      { 'content-type': MERGE_PATCH, 'if-match': String(read.headers['etag']) }
    );
  }

  async function createAccount(
    realmId: string,
    token: string
  ): Promise<string> {
    const created = await send('POST', usersPath(realmId), token, {
      firstName: 'Ada',
    });
    expect(created.statusCode, created.body).toBe(201);
    return created.json<{ id: string }>().id;
  }

  async function readAccount(realmId: string, userId: string, token: string) {
    const read = await send('GET', accountPath(realmId, userId), token);
    expect(read.statusCode, read.body).toBe(200);
    return {
      etag: String(read.headers['etag']),
      body: read.json<AccountBody>(),
    };
  }

  async function editProfile(
    realmId: string,
    userId: string,
    token: string,
    profile: Record<string, string | null>
  ) {
    const { etag } = await readAccount(realmId, userId, token);
    return send(
      'PATCH',
      accountPath(realmId, userId),
      token,
      JSON.stringify({ profile }),
      {
        'content-type': MERGE_PATCH,
        'if-match': etag,
      }
    );
  }

  /** The account's profile rows as the database holds them: key, source, value, verified. */
  async function storedRows(userId: string): Promise<string[]> {
    const { rows } = await app().dbPool.query<{
      attr_key: string;
      source: string;
      attr_value: string;
      verified: boolean;
    }>(
      `SELECT attr_key, source, attr_value, verified FROM user_attributes
        WHERE user_id = $1 AND source IN ('self_reported', 'admin_reported')
        ORDER BY attr_key, source`,
      [userId]
    );
    return rows.map(
      (row) => `${row.attr_key} ${row.source} ${row.attr_value} ${row.verified}`
    );
  }

  it('is the userProfile policy group: in the realm representation and the realm file, never naming a server-set claim', async () => {
    const realm = await defaultRealm();
    const token = await editorToken();
    const before = await send('GET', realmPath(realm.id), token);
    expect(before.statusCode, before.body).toBe(200);
    expect(
      before.json<{ policies: Record<string, unknown> }>().policies[
        'userProfile'
      ]
    ).toEqual({
      // A new realm asks people for their display name (#1094).
      fields: [DEFAULT_DISPLAY_NAME_FIELD],
    });

    const saved = await setSchema(realm.id, token, [DEPARTMENT, NICKNAME]);
    expect(saved.statusCode, saved.body).toBe(200);
    const after = await send('GET', realmPath(realm.id), token);
    expect(
      after.json<{ policies: Record<string, unknown> }>().policies[
        'userProfile'
      ]
    ).toEqual({
      fields: [DEPARTMENT, NICKNAME],
    });

    // A claim the server sets is no field's name, in any spelling.
    for (const name of ['email', 'emailVerified', 'authTime', 'sub']) {
      const refused = await setSchema(realm.id, token, [{ ...NICKNAME, name }]);
      expect(refused.statusCode, name).toBe(422);
      expect(refused.body).toContain('userProfile');
    }

    const url = `${realmPath(realm.id)}/realm-file`;
    const exported = await admin().inject({
      method: 'GET',
      url,
      headers: await adminCallHeaders(token, 'GET', url),
    });
    expect(exported.statusCode, exported.body).toBe(200);
    const parsed = safeParseRealmFile(JSON.parse(exported.body));
    expect(parsed.success, JSON.stringify(parsed)).toBe(true);
    expect(
      exported.json<{ policies: Record<string, unknown> }>().policies[
        'userProfile'
      ]
    ).toEqual({
      fields: [DEPARTMENT, NICKNAME],
    });
  });

  it('lets an admin edit an admin field alone, and the person their own field alone', async () => {
    const realm = await defaultRealm();
    const token = await editorToken();
    expect(
      (await setSchema(realm.id, token, [DEPARTMENT, NICKNAME])).statusCode
    ).toBe(200);
    const userId = await createAccount(realm.id, token);

    const blank = await readAccount(realm.id, userId, token);
    expect(blank.body.profile).toEqual([
      { ...DEPARTMENT, value: null, source: null },
      { ...NICKNAME, value: null, source: null },
    ]);

    // A field the person edits is not the admin's, and nothing is written.
    const refused = await editProfile(realm.id, userId, token, {
      nickname: 'Countess',
    });
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refused.json<{ errors: { pointer: string }[] }>().errors).toEqual([
      expect.objectContaining({ pointer: '/profile/nickname' }),
    ]);
    // Nor a value the field's validators refuse, or a field the schema does not hold.
    expect(
      (await editProfile(realm.id, userId, token, { department: 'sales' }))
        .statusCode
    ).toBe(422);
    expect(
      (await editProfile(realm.id, userId, token, { shoeSize: '42' }))
        .statusCode
    ).toBe(422);
    expect(await storedRows(userId)).toEqual([]);

    const edited = await editProfile(realm.id, userId, token, {
      department: 'eng',
    });
    expect(edited.statusCode, edited.body).toBe(200);
    expect(edited.headers['etag']).not.toBe(blank.etag);
    expect(await storedRows(userId)).toEqual([
      'department admin_reported eng false',
    ]);
    const read = await readAccount(realm.id, userId, token);
    expect(read.body.profile[0]).toMatchObject({
      value: 'eng',
      source: 'admin_reported',
    });

    // The person's path: an admin field is refused, by the check every
    // path runs before it writes, and its own field is written. The person's
    // route (#698) has its own suite, account-profile.integration.test.ts.
    const { changeProfile } = await import('./helpers/user-profile');
    const asPerson = (change: Record<string, string | null>) =>
      app().db.transaction((tx) =>
        changeProfile(app(), {
          realmId: realm.id,
          userId,
          editor: 'user',
          change,
          tx,
        })
      );
    await expect(asPerson({ department: 'ops' })).rejects.toMatchObject({
      statusCode: 422,
      fields: [expect.objectContaining({ pointer: '/profile/department' })],
    });
    expect(await asPerson({ nickname: 'Countess' })).toEqual(['nickname']);
    expect(await storedRows(userId)).toEqual([
      'department admin_reported eng false',
      'nickname self_reported Countess false',
    ]);
    expect((await readAccount(realm.id, userId, token)).body.profile).toEqual([
      { ...DEPARTMENT, value: 'eng', source: 'admin_reported' },
      { ...NICKNAME, value: 'Countess', source: 'self_reported' },
    ]);

    // A required field is not emptied: the patch is refused, and its row stays.
    const required = await editProfile(realm.id, userId, token, {
      department: null,
    });
    expect(required.statusCode, required.body).toBe(422);
    expect(required.json<{ errors: { pointer: string }[] }>().errors).toEqual([
      expect.objectContaining({ pointer: '/profile/department' }),
    ]);
    expect(await storedRows(userId)).toEqual([
      'department admin_reported eng false',
      'nickname self_reported Countess false',
    ]);

    // Once the field is optional, the admin empties it: the row goes.
    expect(
      (
        await setSchema(realm.id, token, [
          { ...DEPARTMENT, required: false },
          NICKNAME,
        ])
      ).statusCode
    ).toBe(200);
    expect(
      (await editProfile(realm.id, userId, token, { department: null }))
        .statusCode
    ).toBe(200);
    expect(await storedRows(userId)).toEqual([
      'nickname self_reported Countess false',
    ]);
  });

  it('keeps the values of a field the schema no longer holds, and reads them when it comes back', async () => {
    const realm = await defaultRealm();
    const token = await editorToken();
    expect(
      (await setSchema(realm.id, token, [DEPARTMENT, NICKNAME])).statusCode
    ).toBe(200);
    const userId = await createAccount(realm.id, token);
    expect(
      (await editProfile(realm.id, userId, token, { department: 'ops' }))
        .statusCode
    ).toBe(200);

    const removed = await setSchema(realm.id, token, [NICKNAME]);
    expect(removed.statusCode, removed.body).toBe(200);
    expect(await storedRows(userId)).toEqual([
      'department admin_reported ops false',
    ]);
    const without = await readAccount(realm.id, userId, token);
    expect(without.body.profile.map((field) => field.name)).toEqual([
      'nickname',
    ]);
    // The account's attributes still show it.
    expect(without.body.attributes).toEqual([
      expect.objectContaining({
        key: 'department',
        source: 'admin_reported',
        value: 'ops',
      }),
    ]);
    // An admin may not write a field the schema no longer holds.
    expect(
      (await editProfile(realm.id, userId, token, { department: 'eng' }))
        .statusCode
    ).toBe(422);

    expect(
      (await setSchema(realm.id, token, [DEPARTMENT, NICKNAME])).statusCode
    ).toBe(200);
    const back = await readAccount(realm.id, userId, token);
    expect(back.body.profile[0]).toMatchObject({
      name: 'department',
      value: 'ops',
      source: 'admin_reported',
    });
  });
});
