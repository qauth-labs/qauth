import { randomUUID } from 'node:crypto';

import * as contract from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE ACCOUNT API'S PROFILE (#698; ADR-020 fork E and §3, ADR-019 Decision 7),
 * against a real Postgres and Redis, one case per acceptance criterion:
 *
 * - the person reads and updates a field that is theirs to edit;
 * - a change to a field they may not edit is refused: one an admin edits, one
 *   the server verified;
 * - a change to `email`, `sub` or another claim the server sets is refused;
 *
 * and the groups, the `If-Match` of a change, the token scopes, and the
 * accounts of two people, who never read or change each other's profile.
 *
 * Tokens are minted as the code exchange mints the account API's, for the
 * account console's backend.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const PROFILE = `${contract.ACCOUNT_API_PREFIX}/profile`;
const MERGE_PATCH = 'application/merge-patch+json';

const NICKNAME = {
  name: 'nickname',
  label: 'Nickname',
  help: 'What the team calls you.',
  type: 'text',
  required: true,
  editor: 'user',
  validators: [{ kind: 'length', min: 2, max: 32 }],
} as const;

const BIRTHDATE = {
  name: 'birthdate',
  label: 'Date of birth',
  help: null,
  type: 'date',
  required: false,
  editor: 'user',
  validators: [{ kind: 'dateRange', min: '1900-01-01', max: '2020-12-31' }],
} as const;

const DEPARTMENT = {
  name: 'department',
  label: 'Department',
  help: null,
  type: 'choice',
  required: false,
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

interface ProfileBody {
  fields: {
    name: string;
    value: string | null;
    editable: boolean;
    verified: boolean;
  }[];
  groups: { id: string; name: string }[];
}

describe('the account API’s profile (#698, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    const realm =
      await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    await setSchema([NICKNAME, BIRTHDATE, DEPARTMENT]);
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** Set the realm's user profile schema, at the counter its policies have now. */
  async function setSchema(fields: readonly unknown[]): Promise<void> {
    const current = await app().policyStore.get(realmId);
    if (current === undefined)
      throw new Error(`no policies for realm ${realmId}`);
    await app().policyStore.update(
      realmId,
      { userProfile: { fields } } as Parameters<
        FastifyInstance['policyStore']['update']
      >[1],
      { expectedVersion: current.version }
    );
    app().realmHostCache.clear();
  }

  function person(): Promise<string> {
    return registerPasswordAccount(
      app(),
      `profile-${randomUUID()}@example.com`
    );
  }

  /** An account API token, as the code exchange mints it for the account console. */
  function token(
    userId: string,
    claims: { readonly scope?: string; readonly act?: { sub: string } } = {}
  ): Promise<string> {
    return signTestAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId: 'account-console',
        aud: contract.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        ...claims,
      }
    );
  }

  function read(bearer: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url: PROFILE,
      headers: { authorization: `Bearer ${bearer}` },
    });
  }

  function patch(
    bearer: string,
    body: unknown,
    headers: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'PATCH',
      url: PROFILE,
      headers: {
        authorization: `Bearer ${bearer}`,
        'content-type': MERGE_PATCH,
        ...headers,
      },
      payload: JSON.stringify(body),
    });
  }

  /** Change fields against the profile's current `ETag`. */
  async function change(bearer: string, fields: Record<string, string | null>) {
    const current = await read(bearer);
    expect(current.statusCode, current.body).toBe(200);
    return patch(
      bearer,
      { fields },
      { 'if-match': String(current.headers['etag']) }
    );
  }

  /** The account's attribute rows as the database holds them, its address left out. */
  async function storedRows(userId: string): Promise<string[]> {
    const rows = await app().repositories.userAttributes.listForAccount(
      realmId,
      userId
    );
    return rows
      .filter((row) => row.key !== 'email')
      .map((row) => `${row.key} ${row.source} ${row.value} ${row.verified}`);
  }

  /** The recorded changes of the account's profile, oldest first: who acted, and the fields. */
  async function profileEvents(
    userId: string
  ): Promise<Record<string, unknown>[]> {
    const { rows } = await app().dbPool.query<Record<string, unknown>>(
      'SELECT actor_type, actor_id, actor_delegation_chain, client_id, data FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
      ['urn:qauth:event:user.profile_changed:v1-rc.0', userId]
    );
    return rows;
  }

  /** What each refused field says: its pointer and its reason. */
  function refusalsOf(
    response: LightMyRequestResponse
  ): [string, string | undefined][] {
    return response
      .json<{ errors: { pointer: string; reason?: string }[] }>()
      .errors.map(({ pointer, reason }) => [pointer, reason]);
  }

  it('lets the person read and update a field that is theirs', async () => {
    const userId = await person();
    const bearer = await token(userId);

    const blank = await read(bearer);
    expect(blank.statusCode, blank.body).toBe(200);
    expect(blank.headers['cache-control']).toBe('no-store');
    expect(blank.json()).toEqual({
      fields: [
        {
          name: 'nickname',
          label: 'Nickname',
          help: 'What the team calls you.',
          type: 'text',
          required: true,
          editable: true,
          verified: false,
          minLength: 2,
          maxLength: 32,
          value: null,
        },
        {
          name: 'birthdate',
          label: 'Date of birth',
          type: 'date',
          required: false,
          editable: true,
          verified: false,
          maxLength: 10,
          min: '1900-01-01',
          max: '2020-12-31',
          value: null,
        },
        {
          name: 'department',
          label: 'Department',
          type: 'choice',
          required: false,
          editable: false,
          verified: false,
          maxLength: 3,
          options: [
            { value: 'eng', label: 'Engineering' },
            { value: 'ops', label: 'Operations' },
          ],
          value: null,
        },
      ],
      groups: [],
    });

    const updated = await change(bearer, {
      nickname: 'Countess',
      birthdate: '1815-12-10',
    });
    // The date is before the realm's earliest day: nothing is written, the nickname included.
    expect(updated.statusCode, updated.body).toBe(422);
    expect(refusalsOf(updated)).toEqual([['/fields/birthdate', 'not_allowed']]);
    expect(await storedRows(userId)).toEqual([]);

    const saved = await change(bearer, {
      nickname: 'Countess',
      birthdate: '1915-12-10',
    });
    expect(saved.statusCode, saved.body).toBe(200);
    expect(saved.headers['etag']).not.toBe(blank.headers['etag']);
    const values = (body: ProfileBody) =>
      body.fields.map(({ name, value }) => [name, value]);
    expect(values(saved.json())).toEqual([
      ['nickname', 'Countess'],
      ['birthdate', '1915-12-10'],
      ['department', null],
    ]);
    // The person's own word, unverified.
    expect(await storedRows(userId)).toEqual([
      'birthdate self_reported 1915-12-10 false',
      'nickname self_reported Countess false',
    ]);
    const again = await read(bearer);
    expect(again.json()).toEqual(saved.json());
    expect(again.headers['etag']).toBe(saved.headers['etag']);

    // `null` empties an optional field, and a field left out keeps its value.
    const emptied = await change(bearer, { birthdate: null });
    expect(emptied.statusCode, emptied.body).toBe(200);
    expect(await storedRows(userId)).toEqual([
      'nickname self_reported Countess false',
    ]);
    // A required one is not emptied.
    const required = await change(bearer, { nickname: null });
    expect(required.statusCode, required.body).toBe(422);
    expect(refusalsOf(required)).toEqual([['/fields/nickname', 'required']]);
    // Each change is recorded by the person's account and its fields, a refused one not at all.
    const bySelf = {
      actor_type: 'user',
      actor_id: userId,
      actor_delegation_chain: null,
      client_id: 'account-console',
    };
    expect(await profileEvents(userId)).toEqual([
      { ...bySelf, data: { fields: ['nickname', 'birthdate'] } },
      { ...bySelf, data: { fields: ['birthdate'] } },
    ]);
  });

  it('refuses a change to a field an admin edits, and keeps its value', async () => {
    const userId = await person();
    const bearer = await token(userId);
    await app().db.transaction((tx) =>
      app().repositories.userAttributes.setProfileValue(
        realmId,
        userId,
        'department',
        'admin_reported',
        'eng',
        tx
      )
    );

    const refused = await change(bearer, {
      nickname: 'Countess',
      department: 'ops',
    });
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refused.json()).toMatchObject({ code: 'unprocessable_content' });
    expect(refusalsOf(refused)).toEqual([['/fields/department', 'read_only']]);
    expect(await storedRows(userId)).toEqual([
      'department admin_reported eng false',
    ]);
    const { fields } = (await read(bearer)).json<ProfileBody>();
    expect(fields[2]).toMatchObject({ value: 'eng', editable: false });
  });

  it('refuses a change to a value the server verified, and never touches its row', async () => {
    const userId = await person();
    const bearer = await token(userId);
    await app().repositories.userAttributes.upsertMany(userId, [
      {
        source: 'oidc_example',
        attrKey: 'birthdate',
        attrValue: '1915-12-10',
        verified: true,
      },
      // Expired: no longer the server's word, so the person's field stays theirs.
      {
        source: 'oidc_example',
        attrKey: 'nickname',
        attrValue: 'Old',
        verified: true,
        expiresAt: Date.now() - 1_000,
      },
    ]);

    const { fields } = (await read(bearer)).json<ProfileBody>();
    expect(fields[0]).toMatchObject({
      value: null,
      editable: true,
      verified: false,
    });
    expect(fields[1]).toMatchObject({
      value: '1915-12-10',
      editable: false,
      verified: true,
    });

    for (const value of ['1990-01-01', null]) {
      const refused = await change(bearer, { birthdate: value });
      expect(refused.statusCode, refused.body).toBe(422);
      expect(refusalsOf(refused)).toEqual([['/fields/birthdate', 'read_only']]);
    }
    expect((await change(bearer, { nickname: 'Countess' })).statusCode).toBe(
      200
    );
    expect(await storedRows(userId)).toEqual([
      'birthdate oidc_example 1915-12-10 true',
      'nickname oidc_example Old true',
      'nickname self_reported Countess false',
    ]);
  });

  it('refuses a change to email, sub and every other claim the server sets, and to the names of the account', async () => {
    const userId = await person();
    const bearer = await token(userId);
    const before = await app().repositories.users.findById(realmId, userId);
    const addresses = () =>
      app().repositories.userAttributes.findByUserIdAndSource(
        userId,
        'self_reported'
      );
    const addressRows = await addresses();

    const refused = await change(bearer, {
      email: 'someone-else@example.com',
      emailVerified: 'true',
      sub: randomUUID(),
      amr: 'pop',
      firstName: 'Ada',
    });
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refusalsOf(refused)).toEqual([
      ['/fields/email', 'unknown'],
      ['/fields/emailVerified', 'unknown'],
      ['/fields/sub', 'unknown'],
      ['/fields/amr', 'unknown'],
      ['/fields/firstName', 'unknown'],
    ]);
    // A claim's own spelling is no field's name at all.
    for (const name of [
      'email_verified',
      'client_id',
      'auth_time',
      'contact.address',
    ]) {
      const invalid = await change(bearer, { [name]: 'x' });
      expect(invalid.statusCode, `${name}: ${invalid.body}`).toBe(400);
      expect(invalid.json()).toMatchObject({ code: 'validation_error' });
    }
    // More members than a schema has fields are refused as one, before any is read.
    const many = Object.fromEntries(
      Array.from({ length: 65 }, (_, i) => [`${i}`, 'x'])
    );
    const tooMany = await change(bearer, many);
    expect(tooMany.statusCode, tooMany.body).toBe(400);
    expect(refusalsOf(tooMany)).toHaveLength(1);
    // Nor is there a member beside `fields`.
    const beside = await patch(
      bearer,
      { email: 'x@example.com' },
      { 'if-match': '*' }
    );
    expect(beside.statusCode, beside.body).toBe(400);

    expect(await app().repositories.users.findById(realmId, userId)).toEqual(
      before
    );
    expect(await addresses()).toEqual(addressRows);
    expect(await storedRows(userId)).toEqual([]);
  });

  it('lists the person’s own groups by name, and joins none', async () => {
    const userId = await person();
    const other = await person();
    const { groups } = app().repositories;
    const settings = {
      description: 'Never shown',
      attributes: {},
      isDefault: false,
    };
    const research = await groups.create(realmId, {
      ...settings,
      name: 'Research',
    });
    const editors = await groups.create(realmId, {
      ...settings,
      name: 'Editors',
    });
    if (!research || !editors) throw new Error('no groups');
    await groups.addMember(realmId, research.id, userId);
    await groups.addMember(realmId, editors.id, userId);
    await groups.addMember(realmId, editors.id, other);

    const bearer = await token(userId);
    const profile = await read(bearer);
    expect(profile.json<ProfileBody>().groups).toEqual([
      { id: editors.id, name: 'Editors' },
      { id: research.id, name: 'Research' },
    ]);
    expect((await read(await token(other))).json<ProfileBody>().groups).toEqual(
      [{ id: editors.id, name: 'Editors' }]
    );
    const joined = await patch(bearer, { groups: [] }, { 'if-match': '*' });
    expect(joined.statusCode, joined.body).toBe(400);

    // Leaving a group makes no edit in progress stale: the ETag is the fields'.
    await groups.removeMember(realmId, research.id, userId);
    const saved = await patch(
      bearer,
      { fields: { nickname: 'Countess' } },
      { 'if-match': String(profile.headers['etag']) }
    );
    expect(saved.statusCode, saved.body).toBe(200);
    expect(saved.json<ProfileBody>().groups).toEqual([
      { id: editors.id, name: 'Editors' },
    ]);
  });

  it('changes the version the caller read, and no other', async () => {
    const userId = await person();
    const bearer = await token(userId);
    const etag = String((await read(bearer)).headers['etag']);

    const unnamed = await patch(
      bearer,
      { fields: { nickname: 'Countess' } },
      {}
    );
    expect(unnamed.statusCode, unnamed.body).toBe(428);
    const json = await patch(
      bearer,
      { fields: { nickname: 'Countess' } },
      { 'if-match': etag, 'content-type': 'application/json' }
    );
    expect(json.statusCode, json.body).toBe(415);

    const answers = await Promise.all(
      ['Ada', 'Countess'].map((nickname) =>
        patch(bearer, { fields: { nickname } }, { 'if-match': etag })
      )
    );
    // Two changes of one version: the account's lock lets one through.
    expect(answers.map((answer) => answer.statusCode).sort()).toEqual([
      200, 412,
    ]);
    expect(await storedRows(userId)).toHaveLength(1);
    // A schema the admin changed since makes the form stale too.
    const current = String((await read(bearer)).headers['etag']);
    await setSchema([
      { ...NICKNAME, label: 'Call name' },
      BIRTHDATE,
      DEPARTMENT,
    ]);
    const stale = await patch(
      bearer,
      { fields: { nickname: 'Ada' } },
      { 'if-match': current }
    );
    expect(stale.statusCode, stale.body).toBe(412);
  });

  it('takes a delegated token, needs the write scope to change, and reaches no one else’s profile', async () => {
    const userId = await person();
    const other = await person();
    const readOnly = await token(userId, { scope: 'qauth:account:read' });
    expect((await read(readOnly)).statusCode).toBe(200);
    const forbidden = await change(readOnly, { nickname: 'Countess' });
    expect(forbidden.statusCode, forbidden.body).toBe(403);

    const delegated = await token(userId, { act: { sub: 'support-agent' } });
    expect((await change(delegated, { nickname: 'Countess' })).statusCode).toBe(
      200
    );
    // The event says who acted, and which field: never the value.
    expect(await profileEvents(userId)).toEqual([
      {
        actor_type: 'client',
        actor_id: 'support-agent',
        actor_delegation_chain: ['support-agent'],
        client_id: 'account-console',
        data: { fields: ['nickname'] },
      },
    ]);
    expect(await storedRows(userId)).toEqual([
      'nickname self_reported Countess false',
    ]);
    expect(await storedRows(other)).toEqual([]);
    expect(
      (await read(await token(other))).json<ProfileBody>().fields[0]?.value
    ).toBeNull();
  });
});
