import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
  type WalkPath,
  type WalkPlan,
} from '@qauth-labs/shared-testing/flow-walk';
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

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { before, failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import {
  expectScopeNamed,
  type RealmAdmins,
  realmAdmins,
  type TestAdmin,
  type TestRealm,
  WRITE_SCOPES,
} from '../testing/realm-admins';
import { SIGNER_SERVICE } from '../testing/service-role-env';

/**
 * The walks of `admin.key-custody` (graphs/flows/admin/key-custody) on the real server, with Postgres and
 * Redis: one call of keys.rotate or keys.retire on a key that is as the walk's `given` says, and what the
 * realm's key store holds after it. admin-realm-keys.integration.test.ts checks what the tokens and the
 * JWKS do from then on.
 */

const { id: flowId, walk } = flowWalks('admin/key-custody');

type Given = WalkPath['given'];
type Verb = 'rotate' | 'retire';

interface Key {
  readonly kid: string;
  readonly purpose: string;
  readonly status: string;
}

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  /** The admin role alone, as a deployment with split roles runs it: it holds no KEK. */
  let withoutSigner: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let admins: RealmAdmins;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    const environment: Record<string, string> = {
      ...baseEnvironment(infra, await generateJwtPem()),
      ...ADMIN_LISTENER_ENVIRONMENT,
    };
    const options = { adminListener: async () => ({}) };
    server = await bootAuthServer(environment, options);
    app = server.app;
    admins = await realmAdmins(app, defined(server.admin));
    const { KEK: _kek, JWT_PRIVATE_KEY: _key, ...rest } = environment;
    withoutSigner = await bootAuthServer(
      { ...rest, ...SIGNER_SERVICE, SERVICE_ROLES: 'admin' },
      { ...options, defaultRealmBoot: false }
    );
  }, 240_000);

  afterAll(async () => {
    await withoutSigner?.close();
    await server?.close();
    await infra?.teardown();
  });

  beforeEach(async (context) => {
    if (server === undefined) context.skip();
    else await resetE2eState(app);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Every key of the realm, as the store has it. */
  async function keysOf({ id }: TestRealm): Promise<Key[]> {
    const { rows } = await app.dbPool.query<Key>(
      'SELECT kid, purpose, status FROM realm_keys WHERE realm_id = $1 ORDER BY kid',
      [id]
    );
    return rows;
  }

  async function keyWith(
    realm: TestRealm,
    purpose: string,
    status: string
  ): Promise<string> {
    const keys = await keysOf(realm);
    return defined(
      keys.find((key) => key.purpose === purpose && key.status === status)
    ).kid;
  }

  const keyPath = ({ id }: TestRealm, kid: string) =>
    `${id}/keys/${encodeURIComponent(kid)}`;

  async function etagOf(by: TestAdmin, realm: TestRealm, kid: string) {
    const read = await admins.call(by, {
      method: 'GET',
      path: keyPath(realm, kid),
    });
    expect(read.statusCode, read.body).toBe(200);
    return String(read.headers['etag']);
  }

  /** One whole change of a key by an admin of its own, from the approval to the commit. */
  async function change(realm: TestRealm, kid: string, verb: Verb) {
    const by = await admins.person();
    const headers = await admins.approved(by, realm.id, {
      operation: `keys.${verb}`,
      params: { kid },
      body: {},
    });
    const response = await admins.call(by, {
      method: 'POST',
      path: `${keyPath(realm, kid)}/${verb}`,
      body: {},
      headers: { 'if-match': '*', ...headers },
    });
    expect(response.statusCode, response.body).toBe(200);
  }

  /** The realm's key as `given.key` names it, with a next key beside it where one waits. */
  async function keyOf({ key, nextKey }: Given, realm: TestRealm) {
    const active = await keyWith(realm, 'token_signing', 'active');
    if (nextKey === 'waits') await change(realm, active, 'rotate');
    switch (key) {
      case 'otherToken':
        return keyWith(realm, 'token_signing', 'next');
      case 'compromised':
        await change(realm, active, 'retire');
        return active;
      case 'activeScheduled':
        return keyWith(realm, 'event_signing', 'active');
      case 'notHeld': {
        // Another realm's key, which is not found either.
        const other = await admins.realm({ keys: true });
        return keyWith(other, 'token_signing', 'active');
      }
      default:
        return active;
    }
  }

  async function run({ given, states, transitions }: WalkPath) {
    const last = defined(states.at(-1));
    const taken = transitions.map((transition) => transition.split('|')[1]);
    const verb: Verb = taken[0] === 'ROTATE' ? 'rotate' : 'retire';
    const realm = await admins.realm({ keys: true });
    const kid = await keyOf(given, realm);
    const by = await admins.person(
      given['caller'] === 'noPermission'
        ? { role: 'editor' }
        : given['caller'] === 'writeScopeOnly'
          ? { scope: WRITE_SCOPES }
          : {}
    );
    const reader = await admins.person({ role: 'viewer' });
    const etag =
      given['key'] === 'notHeld' ? '*' : await etagOf(reader, realm, kid);
    if (given['ifMatch'] === 'stale') await change(realm, kid, 'rotate');
    const approval =
      given['approval'] === 'approved'
        ? await admins.approved(by, realm.id, {
            operation: `keys.${verb}`,
            params: { kid },
            body: {},
          })
        : undefined;
    if (taken.includes('FAIL.moved')) {
      const active = await keyWith(realm, 'token_signing', 'active');
      // The first call of the transaction, before the key library takes the realm's key lock.
      before(app.repositories.adminApprovals, 'consume', () =>
        change(realm, active, 'rotate')
      );
    }
    const fault = taken.includes('FAIL.server')
      ? failOnce(app.repositories.events, 'emit')
      : undefined;
    const start = await keysOf(realm);

    const response = await admins.call(by, {
      method: 'POST',
      path: `${keyPath(realm, kid)}/${verb}`,
      body: {},
      headers: {
        ...(given['ifMatch'] === 'missing' ? {} : { 'if-match': etag }),
        ...approval,
      },
      ...(given['process'] === 'adminAlone'
        ? { at: defined(withoutSigner?.admin) }
        : {}),
    });

    if (last === 'forbidden.no_permission')
      expectScopeNamed(response, undefined);
    if (last === 'insufficient_scope.no_security_scope')
      expectScopeNamed(response, 'qauth:admin:security');
    if (fault !== undefined) expect(fault.failed()).toBe(true);
    const after = await keysOf(realm);
    if (last.startsWith('rotated')) {
      const waits = given['nextKey'] === 'waits';
      const { rotations } = response.json<{
        rotations: { keys: { kid: string }[]; created: boolean }[];
      }>();
      expect(new Set(rotations.map(({ created }) => created))).toEqual(
        new Set([!waits])
      );
      const next = rotations.flatMap(({ keys }) => keys.map((key) => key.kid));
      for (const each of next)
        expect(after).toContainEqual(
          expect.objectContaining({ kid: each, status: 'next' })
        );
      // The key signs on; a next key that waited is kept and no second one is made.
      expect(after).toContainEqual(
        expect.objectContaining({ kid, status: 'active' })
      );
      if (waits) expect(after).toEqual(start);
      else expect(after).toHaveLength(start.length + next.length);
    } else if (last.startsWith('retired')) {
      expect(after).toContainEqual(
        expect.objectContaining({ kid, status: 'compromised' })
      );
      const { sessionRevocation } = response.json<{
        sessionRevocation: { reason: string; state: string } | null;
      }>();
      if (last === 'retired')
        expect(sessionRevocation).toMatchObject({
          reason: 'key_retired',
          state: 'running',
        });
    } else if (!taken.includes('FAIL.moved')) {
      expect(after).toEqual(start);
    }
    if (approval !== undefined)
      expect(await admins.approvalStatus(approval)).toBe(
        response.statusCode === 200 ? 'consumed' : 'approved'
      );
    return httpAnswer(response);
  }

  const NO_APPROVAL: Given = { approval: 'missing' };
  const asked = (
    title: string,
    given: Given,
    events: WalkEvent[],
    ends: string
  ): readonly [string, WalkPlan] => [title, { given, events, ends }];

  it.each([
    asked(
      'retires the active token key and signs out what it served',
      {},
      ['RETIRE', 'DONE'],
      'retired'
    ),
    asked(
      'retires a key that never signed, with no session to end',
      { key: 'otherToken', nextKey: 'waits', signed: 'no' },
      ['RETIRE', 'DONE'],
      'retired.never_signed'
    ),
    asked(
      'publishes the next key of a rotation',
      {},
      ['ROTATE', 'DONE'],
      'rotated'
    ),
    asked(
      'answers the next key that waits already',
      { nextKey: 'waits' },
      ['ROTATE', 'DONE'],
      'rotated.waiting'
    ),
    asked(
      'refuses a call without If-Match',
      { ifMatch: 'missing', ...NO_APPROVAL },
      ['RETIRE'],
      'precondition_required.no_if_match'
    ),
    asked(
      'refuses a role without keys.security',
      { caller: 'noPermission', ...NO_APPROVAL },
      ['RETIRE'],
      'forbidden.no_permission'
    ),
    asked(
      'refuses a token of the write scope',
      { caller: 'writeScopeOnly', ...NO_APPROVAL },
      ['ROTATE'],
      'insufficient_scope.no_security_scope'
    ),
    asked(
      'finds no key of another realm',
      { key: 'notHeld', ...NO_APPROVAL },
      ['RETIRE'],
      'not_found.key'
    ),
    asked(
      'rotates no key that waits',
      { key: 'otherToken', nextKey: 'waits', ...NO_APPROVAL },
      ['ROTATE'],
      'conflict.not_rotatable'
    ),
    asked(
      'retires no key that signs no token',
      { key: 'activeScheduled', ...NO_APPROVAL },
      ['RETIRE'],
      'conflict.not_retirable'
    ),
    asked(
      'retires no key twice',
      { key: 'compromised', ...NO_APPROVAL },
      ['RETIRE'],
      'conflict.not_retirable'
    ),
    asked(
      'refuses another version than the key’s',
      { ifMatch: 'stale', ...NO_APPROVAL },
      ['RETIRE'],
      'precondition_failed.key_moved'
    ),
    asked(
      'refuses a call without an approval',
      NO_APPROVAL,
      ['RETIRE'],
      'approval_required.no_approval'
    ),
    asked(
      'changes no key on a process without the signer',
      { process: 'adminAlone' },
      ['RETIRE'],
      'service_unavailable.no_signer'
    ),
    ...(['ROTATE', 'RETIRE'] as const).flatMap((event) => [
      asked(
        `refuses to ${event.toLowerCase()} a key that moved before the lock`,
        {},
        [event, 'FAIL.moved'],
        'precondition_failed.key_moved'
      ),
      asked(
        `changes nothing when the database fails to ${event.toLowerCase()} a key`,
        {},
        [event, 'FAIL.server'],
        'internal_error.key_store'
      ),
    ]),
  ])('%s', (_title, plan) => walk(plan, run));
});
