import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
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
 * A PASSKEY REQUIRED WHERE PASSKEY SIGN-IN IS ON (#700), against a real
 * Postgres and Redis. With WEBAUTHN_ENABLED, the admin listener lets an admin
 * require `setup_passkey` of one account and of every member of a group: the
 * listener reads the switch of the server it serves. The main suite
 * (`admin-required-actions.integration.test.ts`) runs with passkey sign-in
 * off, where both are refused with 409.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';

interface Job {
  readonly id: string;
  readonly action: string;
  readonly state: 'running' | 'completed' | 'failed';
  readonly added: number;
}

describe('setup_passkey with passkey sign-in on (#700, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  let booted: BootedAuthServer | undefined;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        WEBAUTHN_ENABLED: 'true',
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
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

  /** An account of the realm with no admin grant. */
  async function account(realmId: string): Promise<string> {
    return (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
  }

  /** An editor of the realm, and its token. */
  async function editorOf(realm: {
    id: string;
    issuer: string;
  }): Promise<string> {
    const userId = await account(realm.id);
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

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST',
    url: string,
    token: string,
    payload?: unknown
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: await adminCallHeaders(token, method, url),
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  it('requires a passkey of one account, and of every member of a group', async () => {
    const realm = await defaultRealm();
    const editor = await editorOf(realm);
    const realmPath = `/admin/v1-rc.0/realms/${realm.id}`;

    const userId = await account(realm.id);
    const added = await send(
      'POST',
      `${realmPath}/users/${userId}/required-actions`,
      editor,
      {
        action: 'setup_passkey',
      }
    );
    expect(added.statusCode, added.body).toBe(200);
    expect(added.json()).toMatchObject({
      userId,
      action: 'setup_passkey',
      changed: true,
    });

    const crew = await app().repositories.groups.create(realm.id, {
      name: `group-${randomUUID().slice(0, 8)}`,
      description: null,
      attributes: {},
      isDefault: false,
    });
    if (crew === undefined) throw new Error('no group');
    const member = await account(realm.id);
    await app().dbPool.query(
      'INSERT INTO group_members (realm_id, group_id, user_id) VALUES ($1, $2, $3)',
      [realm.id, crew.id, member]
    );
    const jobsPath = `${realmPath}/groups/${crew.id}/required-action-jobs`;
    const started = await send('POST', jobsPath, editor, {
      action: 'setup_passkey',
    });
    expect(started.statusCode, started.body).toBe(202);
    let job = started.json<Job>();
    expect(job.action).toBe('setup_passkey');

    // Read the job until it no longer runs, on the monotonic clock.
    const deadline = performance.now() + 60_000;
    while (job.state === 'running' && performance.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const read = await send('GET', `${jobsPath}/${job.id}`, editor);
      expect(read.statusCode, read.body).toBe(200);
      job = read.json<Job>();
    }
    expect(job).toMatchObject({ state: 'completed', added: 1 });
    const { rows } = await app().dbPool.query<{ action: string }>(
      'SELECT action FROM user_required_actions WHERE realm_id = $1 AND user_id = $2',
      [realm.id, member]
    );
    expect(rows).toEqual([{ action: 'setup_passkey' }]);
  });
});
