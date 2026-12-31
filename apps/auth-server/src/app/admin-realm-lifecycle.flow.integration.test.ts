import { AsyncResource } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkPath,
  type WalkPlan,
} from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
import { before } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import {
  type AdminCall,
  expectScopeNamed,
  READ_SCOPE,
  type RealmAdmins,
  realmAdmins,
  type TestAdmin,
  type TestRealm,
  WRITE_SCOPES,
} from '../testing/realm-admins';
import { SIGNER_SERVICE } from '../testing/service-role-env';

/**
 * The walks of the realm lifecycle's flows (graphs/flows/admin/realm-create, realm-delete, realm-disable,
 * realm-hosts and realm-split) on the real server, with Postgres and Redis. Each walk makes the
 * deployment, the caller and the request its `given` names, sends the call through the admin listener,
 * and holds the answer and what the database has after it. What another request changes while a call
 * waits for a lock is changed right before the lock. admin-realm-lifecycle.integration.test.ts checks
 * the answers' members, the events and the audit rows.
 */

const create = flowWalks('admin/realm-create');
const remove = flowWalks('admin/realm-delete');
const disable = flowWalks('admin/realm-disable');
const hosts = flowWalks('admin/realm-hosts');
const split = flowWalks('admin/realm-split');

type Walk = readonly [title: string, plan: WalkPlan];
type Given = WalkPath['given'];

const SECURITY_SCOPE = 'qauth:admin:security';
const WRITE_SCOPE = 'qauth:admin:write';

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

const realms = () => app.repositories.realms;
const operatorId = async () => defined(await realms().findOperator()).id;
const exists = async (name: string) =>
  (await realms().findByName(name)) !== undefined;
const etagOf = async (by: TestAdmin, realmId: string): Promise<string> =>
  String(
    (await admins.call(by, { method: 'GET', path: realmId })).headers['etag']
  );

/** An admin as `given.caller` says, whose call acts on `target`. */
function callerOf(
  { caller }: Given,
  target: { readonly id: string },
  { withheld, lacks }: { withheld: string; lacks: 'viewer' | 'editor' }
): Promise<TestAdmin> {
  switch (caller) {
    case 'writeScopeOnly':
      return admins.person({ scope: WRITE_SCOPES });
    case 'readScopeOnly':
      return admins.person({ role: 'editor', scope: READ_SCOPE });
    case 'noPermission':
      return admins.person({ role: lacks });
    case 'realmLocalAdmin':
      return admins.person({ home: target, on: target, role: [withheld] });
    case 'operatorEditor':
      return admins.person({ role: 'editor' });
    default:
      return admins.person();
  }
}

/** Holds that a 403 names the missing scope exactly where the token alone withholds the permission. */
function expectRefusal(
  { given, states }: WalkPath,
  response: LightMyRequestResponse,
  scope: string
): void {
  const last = states.at(-1);
  if (last === 'forbidden.no_permission') expectScopeNamed(response, undefined);
  if (last?.startsWith('insufficient_scope') === true) {
    expect(['writeScopeOnly', 'readScopeOnly']).toContain(given['caller']);
    expectScopeNamed(response, scope);
  }
}

/** The name and the issuer a new realm is asked for with, as `given.issuer` and `given.taken` say. */
async function newRealmOf(
  { issuer, taken }: Given,
  other: TestRealm
): Promise<{ name: string; issuer: string }> {
  const name = `new-${randomUUID().slice(0, 8)}`;
  if (issuer === 'notUrl') return { name, issuer: 'realm.example.com' };
  if (issuer === 'notARealmHost')
    return { name, issuer: 'https://*.example.com' };
  if (taken === 'nameOrIssuer')
    return { name: other.name, issuer: `https://${name}.example.com` };
  if (taken === 'host') {
    const host = `${name}.internal.example.com`;
    await realms().addEndpointHost(other.id, host);
    return { name, issuer: `https://${host}` };
  }
  return { name, issuer: `https://${name}.example.com` };
}

/**
 * Makes `change` another request's: run where this is called, outside the admin handler that waits for it, whose
 * scope refuses every repository call but its transaction's (admin/handler-scope.ts).
 */
const elsewhere = (change: () => Promise<unknown>) =>
  AsyncResource.bind(change);

/** What Postgres answers once a lock was held for longer than the limit. */
const lockTimeout = () =>
  Promise.reject(
    Object.assign(new Error('canceling statement due to lock timeout'), {
      code: '55P03',
    })
  );

/** What the discovery document of a host answers, as any client asks it. */
const discovery = (host: string) =>
  app.inject({
    method: 'GET',
    url: '/.well-known/openid-configuration',
    headers: { host },
  });

/** How many keys the realm of `host` serves. */
async function servedKeys(host: string): Promise<number> {
  const response = await app.inject({
    method: 'GET',
    url: '/.well-known/jwks.json',
    headers: { host },
  });
  expect(response.statusCode, response.body).toBe(200);
  return response.json<{ keys: unknown[] }>().keys.length;
}

/** The operator-realm split of another admin, from its approval to its commit. */
async function splitNow(realmId: string): Promise<void> {
  const by = await admins.person();
  const name = `ops-${randomUUID().slice(0, 8)}`;
  const body = { name, issuer: `https://${name}.example.com` };
  const headers = await admins.approved(by, realmId, {
    operation: 'realms.operator.split',
    body,
  });
  const response = await admins.call(by, {
    method: 'POST',
    path: `${realmId}/split`,
    body,
    headers,
  });
  expect(response.statusCode, response.body).toBe(201);
  expect(await operatorId()).not.toBe(realmId);
}

const SANDBOX: Given = { kind: 'sandbox', live: 'liveRealm' };
const NO_APPROVAL: Given = { approval: 'missing' };

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${create.id}, on the real server`, () => {
  async function run(path: WalkPath) {
    const { given } = path;
    const sandbox = given['kind'] === 'sandbox';
    const operator = await admins.operator();
    const operatorRealm = { ...operator, host: new URL(operator.issuer).host };
    const other =
      given['split'] === 'notYet'
        ? operatorRealm
        : await admins.realm({ keys: true });
    let target = given['path'] === 'otherRealm' || sandbox ? other : operator;
    if (given['live'] === 'hasSandbox')
      await admins.realm({ sandboxOf: other });
    if (given['live'] === 'isSandbox')
      target = await admins.realm({ sandboxOf: other });
    if (given['live'] === 'isOperator') target = operator;
    const by = await callerOf(given, target, {
      withheld: 'realms.security',
      lacks: 'editor',
    });
    const body = await newRealmOf(given, other);
    const request = {
      operation: sandbox ? 'realms.sandbox.create' : 'realms.create',
      body,
    };
    const approval =
      given['approval'] === 'approved'
        ? await admins.approved(by, target.id, request)
        : undefined;
    if (given['pathUnderLock'] === 'splitMeanwhile') {
      before(
        realms(),
        'lockProvisioning',
        elsewhere(() => splitNow(target.id))
      );
    }
    // The only realm beside the operator realm is never deleted.
    if (given['turn'] === 'gone') await admins.realm();
    const turns: Record<string, () => Promise<unknown>> = {
      busy: lockTimeout,
      gone: async () => expect(await realms().delete(target.id)).toBe(true),
    };
    const turn = turns[String(given['turn'])];
    if (turn !== undefined)
      before(realms(), 'lockProvisioning', elsewhere(turn));

    const response = await admins.call(by, {
      method: 'POST',
      path: `${target.id}/${sandbox ? 'sandbox' : 'realms'}`,
      body,
      ...(approval === undefined ? {} : { headers: approval }),
      ...(given['signer'] === 'absent'
        ? { at: defined(withoutSigner?.admin) }
        : {}),
    });

    expectRefusal(path, response, SECURITY_SCOPE);
    if (path.states.at(-1) === 'created') {
      const made = defined(await realms().findByName(body.name));
      expect(made.sandboxOfRealmId).toBe(sandbox ? target.id : null);
      expect(response.headers['location']).toBe(
        `/admin/v1-rc.0/realms/${made.id}`
      );
      expect(await servedKeys(`${body.name}.example.com`)).toBeGreaterThan(0);
    } else {
      expect(await exists(body.name)).toBe(given['taken'] === 'nameOrIssuer');
      // A refusal takes the whole call back, the approval's use with it.
      if (approval !== undefined)
        expect(await admins.approvalStatus(approval)).toBe(
          given['turn'] === 'gone' ? undefined : 'approved'
        );
    }
    return httpAnswer(response);
  }

  const asked = (title: string, given: Given, ends: string): Walk => [
    title,
    { given, events: ['CREATE'], ends },
  ];
  it.each<Walk>([
    asked('creates a realm with its keys', {}, 'created'),
    asked('creates a live realm’s sandbox', SANDBOX, 'created'),
    asked(
      'refuses a role without realms.security',
      { caller: 'noPermission', ...NO_APPROVAL },
      'forbidden.no_permission'
    ),
    asked(
      'refuses a realm-local admin whose role lists realms.security',
      { ...SANDBOX, caller: 'realmLocalAdmin', ...NO_APPROVAL },
      'forbidden.no_permission'
    ),
    asked(
      'refuses a token of the write scope',
      { caller: 'writeScopeOnly', ...NO_APPROVAL },
      'insufficient_scope.no_security_scope'
    ),
    asked(
      'refuses a call without an approval',
      NO_APPROVAL,
      'approval_required.no_approval'
    ),
    asked(
      'asks for another try at a sandbox when another change of a realm holds the lock too long',
      { ...SANDBOX, turn: 'busy' },
      'service_unavailable.realm_busy'
    ),
    asked(
      'has no approval left for a sandbox when a deletion took the live realm meanwhile',
      { ...SANDBOX, turn: 'gone' },
      'approval_required.no_approval'
    ),
    asked(
      'finds no realm collection under another realm',
      { path: 'otherRealm' },
      'not_found.not_the_operator_realm'
    ),
    asked(
      'creates nothing on a process without the signer',
      { signer: 'absent' },
      'service_unavailable.no_signer'
    ),
    asked(
      'refuses an issuer that is no URL',
      { issuer: 'notUrl' },
      'unprocessable_content.issuer'
    ),
    asked(
      'refuses an issuer on a wildcard host',
      { issuer: 'notARealmHost' },
      'unprocessable_content.issuer'
    ),
    asked(
      'refuses a realm under a realm that lost the operator flag meanwhile',
      { split: 'notYet', pathUnderLock: 'splitMeanwhile' },
      'not_found.not_the_operator_realm'
    ),
    asked(
      'refuses a second realm before the split',
      { split: 'notYet' },
      'conflict.operator_realm_not_split'
    ),
    asked(
      'refuses a second sandbox',
      { kind: 'sandbox', live: 'hasSandbox' },
      'conflict.live_realm_has_one'
    ),
    asked(
      'refuses the sandbox of a sandbox',
      { kind: 'sandbox', live: 'isSandbox' },
      'conflict.sandbox_of_sandbox'
    ),
    asked(
      'refuses the sandbox of the operator realm',
      { kind: 'sandbox', live: 'isOperator' },
      'conflict.operator_realm'
    ),
    asked(
      'refuses a host a realm has',
      { taken: 'host' },
      'already_exists.host'
    ),
    asked(
      'refuses a name a realm has',
      { taken: 'nameOrIssuer' },
      'already_exists.name_or_issuer'
    ),
  ])('%s', (_title, plan) => create.walk(plan, run));
});

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${remove.id}, on the real server`, () => {
  async function run(path: WalkPath) {
    const { given } = path;
    const kind = given['realm'];
    // The realm this server started with, once the operator realm is split from it.
    const started = await admins.operator();
    if (kind === 'defaultRealm') await splitNow(started.id);
    const realm =
      kind === 'defaultRealm'
        ? { ...started, host: new URL(started.issuer).host }
        : await admins.realm({ keys: true });
    const others = kind === 'lastBesideOperator' ? [] : [await admins.realm()];
    if (kind === 'liveWithSandbox') await admins.realm({ sandboxOf: realm });
    const target = kind === 'operatorRealm' ? await admins.operator() : realm;
    const by = await callerOf(given, target, {
      withheld: 'realms.security',
      lacks: 'editor',
    });
    const reader = await admins.person({ role: 'viewer' });
    const etag = await etagOf(reader, target.id);
    if (given['ifMatch'] === 'stale') await move(target.id);
    const approval =
      given['approval'] === 'approved'
        ? await admins.approved(by, target.id, { operation: 'realms.delete' })
        : undefined;
    const changes: Record<string, () => Promise<unknown>> = {
      gone: () => realms().delete(target.id),
      busy: lockTimeout,
      sandboxAdded: () => admins.realm({ sandboxOf: realm }),
      moved: () => move(target.id),
      othersDeleted: () =>
        Promise.all(others.map(({ id }) => realms().delete(id))),
    };
    const change = changes[String(given['underLock'])];
    if (change !== undefined)
      before(realms(), 'lockProvisioning', elsewhere(change));

    const response = await admins.call(by, {
      method: 'DELETE',
      path: target.id,
      headers: {
        ...(given['ifMatch'] === 'missing'
          ? {}
          : { 'if-match': given['ifMatch'] === 'star' ? '*' : etag }),
        ...approval,
      },
    });

    expectRefusal(path, response, SECURITY_SCOPE);
    const left = await realms().findById(target.id);
    if (path.states.at(-1) === 'deleted' || given['underLock'] === 'gone')
      expect(left).toBeUndefined();
    else expect(left).toMatchObject({ id: target.id });
    if (path.states.at(-1) !== 'deleted' && approval !== undefined)
      expect(await admins.approvalStatus(approval)).toBe(
        given['underLock'] === 'gone' ? undefined : 'approved'
      );
    return httpAnswer(response);
  }

  /** Another admin's change of the realm, which moves its version. */
  async function move(realmId: string): Promise<void> {
    const response = await admins.call(
      await admins.person({ role: 'editor' }),
      {
        method: 'POST',
        path: `${realmId}/disable`,
      }
    );
    expect(response.statusCode, response.body).toBe(200);
  }

  const asked = (title: string, given: Given, ends: string): Walk => [
    title,
    { given, events: ['DELETE'], ends },
  ];
  it.each<Walk>([
    asked('deletes a realm as it stands', {}, 'deleted'),
    asked('deletes a realm at its ETag', { ifMatch: 'current' }, 'deleted'),
    asked(
      'refuses a call without If-Match',
      { ifMatch: 'missing', ...NO_APPROVAL },
      'precondition_required.no_if_match'
    ),
    asked(
      'refuses a role without realms.security',
      { caller: 'noPermission', ...NO_APPROVAL },
      'forbidden.no_permission'
    ),
    asked(
      'refuses a realm-local admin whose role lists realms.security',
      { caller: 'realmLocalAdmin', ...NO_APPROVAL },
      'forbidden.no_permission'
    ),
    asked(
      'refuses a token of the write scope',
      { caller: 'writeScopeOnly', ...NO_APPROVAL },
      'insufficient_scope.no_security_scope'
    ),
    asked(
      'keeps the operator realm',
      { realm: 'operatorRealm', ...NO_APPROVAL },
      'conflict.operator_realm'
    ),
    asked(
      'keeps the default realm',
      { realm: 'defaultRealm', ...NO_APPROVAL },
      'conflict.default_realm'
    ),
    asked(
      'keeps a live realm whose sandbox exists',
      { realm: 'liveWithSandbox', ...NO_APPROVAL },
      'conflict.live_realm_has_sandbox'
    ),
    asked(
      'keeps the only realm beside the operator realm',
      { realm: 'lastBesideOperator', ...NO_APPROVAL },
      'conflict.last_realm_beside_operator'
    ),
    asked(
      'refuses another version than the realm’s',
      { ifMatch: 'stale', ...NO_APPROVAL },
      'precondition_failed.state_moved'
    ),
    asked(
      'refuses a call without an approval',
      NO_APPROVAL,
      'approval_required.no_approval'
    ),
    asked(
      'has no approval left when another call deleted the realm meanwhile',
      { underLock: 'gone' },
      'approval_required.no_approval'
    ),
    asked(
      'asks for another try when another change of a realm holds the lock too long',
      { underLock: 'busy' },
      'service_unavailable.realm_busy'
    ),
    asked(
      'keeps a realm that got a sandbox meanwhile',
      { underLock: 'sandboxAdded' },
      'conflict.live_realm_has_sandbox'
    ),
    asked(
      'keeps a realm whose neighbours went meanwhile',
      { underLock: 'othersDeleted' },
      'conflict.last_realm_beside_operator'
    ),
    asked(
      'keeps a realm that changed since its approval',
      { underLock: 'moved' },
      'precondition_failed.state_moved'
    ),
  ])('%s', (_title, plan) => remove.walk(plan, run));
});

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${disable.id}, on the real server`, () => {
  async function run(path: WalkPath) {
    const { given, transitions } = path;
    const tenant = await admins.realm({ keys: true });
    const target =
      given['realm'] === 'operatorRealm' ? await admins.operator() : tenant;
    const by = await callerOf(given, target, {
      withheld: 'realms.write',
      lacks: 'viewer',
    });
    const enabled = async () =>
      defined(await realms().findById(target.id)).enabled;

    let last: LightMyRequestResponse | undefined;
    let expected = true;
    for (const taken of transitions) {
      const event = taken.split('|')[1];
      if (event === 'REQUEST') {
        last = await discovery(tenant.host);
        expect(last.statusCode).toBe(expected ? 200 : 421);
      } else if (event === 'DISABLE' || event === 'ENABLE') {
        last = await admins.call(by, {
          method: 'POST',
          path: `${target.id}/${event.toLowerCase()}`,
        });
        if (last.statusCode === 200) {
          expected = event === 'ENABLE';
          expect(last.json()).toMatchObject({ enabled: expected });
        }
      }
      expect(await enabled()).toBe(expected);
    }
    const response = defined(last);
    expectRefusal(path, response, WRITE_SCOPE);
    return httpAnswer(response);
  }

  it.each<Walk>([
    [
      'disables a realm, whose host then answers for no realm',
      {
        events: ['DISABLE', 'REQUEST'],
        ends: 'misdirected_request.realm_disabled',
      },
    ],
    [
      'takes each call twice, and serves the realm again once it is enabled',
      {
        events: ['DISABLE', 'DISABLE', 'ENABLE', 'ENABLE', 'REQUEST'],
        ends: 'realmState',
      },
    ],
    [
      'never disables the operator realm',
      {
        given: { realm: 'operatorRealm' },
        events: ['DISABLE'],
        ends: 'conflict.operator_realm',
      },
    ],
    ...['DISABLE', 'ENABLE'].flatMap((event): Walk[] => [
      [
        `refuses ${event} to a role without realms.write`,
        {
          given: { caller: 'noPermission' },
          events: [event],
          ends: 'forbidden.no_permission',
        },
      ],
      [
        `refuses ${event} to a realm-local admin whose role lists realms.write`,
        {
          given: { caller: 'realmLocalAdmin' },
          events: [event],
          ends: 'forbidden.no_permission',
        },
      ],
      [
        `refuses ${event} to a token of the read scope`,
        {
          given: { caller: 'readScopeOnly' },
          events: [event],
          ends: 'insufficient_scope.no_write_scope',
        },
      ],
    ]),
  ])('%s', (_title, plan) => disable.walk(plan, run));
});

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${hosts.id}, on the real server`, () => {
  async function run(path: WalkPath) {
    const { given, transitions } = path;
    const tenant = await admins.realm({ keys: true });
    const other = await admins.realm();
    const endpoint = `api-${randomUUID().slice(0, 8)}.internal`;
    await realms().addEndpointHost(tenant.id, endpoint);
    const by = await callerOf(given, tenant, {
      withheld: 'realms.write',
      lacks: 'viewer',
    });
    const held = async () =>
      (await realms().listHosts(tenant.id)).map(({ host }) => host).sort();
    const start = [tenant.host, endpoint].sort();
    expect(await held()).toEqual(start);

    const adds = transitions[0]?.split('|')[1] === 'ADD';
    const free = `free-${randomUUID().slice(0, 8)}.internal`;
    const added = { free, taken: other.host, notAHost: '*.example.com' };
    const named = {
      // The issuer host in another spelling is the issuer host.
      issuerHost: tenant.host.toUpperCase(),
      endpointHost: endpoint,
      notHeld: other.host,
    };
    const call: AdminCall = adds
      ? {
          method: 'POST',
          path: `${tenant.id}/hosts`,
          body: { host: added[given['newHost'] as keyof typeof added] },
        }
      : {
          method: 'DELETE',
          path: `${tenant.id}/hosts/${named[given['namedHost'] as keyof typeof named]}`,
        };
    const response = await admins.call(by, call);

    expectRefusal(path, response, WRITE_SCOPE);
    const last = path.states.at(-1);
    if (last === 'hostAdded')
      expect(await held()).toEqual([...start, free].sort());
    else if (last === 'hostRemoved')
      expect(await held()).toEqual([tenant.host]);
    else expect(await held()).toEqual(start);
    if (last === 'unprocessable_content.host')
      expect(response.json()).toMatchObject({ errors: [{ pointer: '/host' }] });
    return httpAnswer(response);
  }

  const adds = (given: Given, ends: string): Walk => [
    `answers ${ends} to an addition with ${JSON.stringify(given)}`,
    { given, events: ['ADD'], ends },
  ];
  const removes = (given: Given, ends: string): Walk => [
    `answers ${ends} to a removal with ${JSON.stringify(given)}`,
    {
      given: { namedHost: 'endpointHost', ...given },
      events: ['REMOVE'],
      ends,
    },
  ];
  it.each<Walk>([
    adds({}, 'hostAdded'),
    adds({ newHost: 'taken' }, 'already_exists.host'),
    adds({ newHost: 'notAHost' }, 'unprocessable_content.host'),
    removes({}, 'hostRemoved'),
    removes({ namedHost: 'issuerHost' }, 'conflict.issuer_host_permanent'),
    removes({ namedHost: 'notHeld' }, 'not_found.host'),
    ...[adds, removes].flatMap((asks) => [
      asks({ caller: 'noPermission' }, 'forbidden.no_permission'),
      asks({ caller: 'realmLocalAdmin' }, 'forbidden.no_permission'),
      asks({ caller: 'readScopeOnly' }, 'insufficient_scope.no_write_scope'),
    ]),
  ])('%s', (_title, plan) => hosts.walk(plan, run));
});

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${split.id}, on the real server`, () => {
  async function run(path: WalkPath) {
    const { given } = path;
    const operator = await admins.operator();
    const former = { ...operator, host: new URL(operator.issuer).host };
    const other =
      given['deployment'] === 'alreadySplit'
        ? await admins.realm({ keys: true })
        : former;
    const target = given['path'] === 'otherRealm' ? other : former;
    const by = await callerOf(given, target, {
      withheld: 'realms.security',
      lacks: 'editor',
    });
    const body = await newRealmOf(given, former);
    const approval =
      given['approval'] === 'approved'
        ? await admins.approved(by, target.id, {
            operation: 'realms.operator.split',
            body,
          })
        : undefined;

    const response = await admins.call(by, {
      method: 'POST',
      path: `${target.id}/split`,
      body,
      ...(approval === undefined ? {} : { headers: approval }),
      ...(given['signer'] === 'absent'
        ? { at: defined(withoutSigner?.admin) }
        : {}),
    });

    expectRefusal(path, response, SECURITY_SCOPE);
    const grants = await app.repositories.adminGrants.listLive(
      by.approver.realmId,
      by.userId
    );
    if (path.states.at(-1) === 'split') {
      const made = defined(await realms().findByName(body.name));
      expect(await operatorId()).toBe(made.id);
      expect(await servedKeys(`${body.name}.example.com`)).toBeGreaterThan(0);
      expect(grants).toEqual([]);
      expect(response.json()).toMatchObject({
        formerOperatorRealm: { id: former.id },
        revokedGrants: [expect.any(String)],
        enrolment: { role: 'security-admin' },
      });
    } else {
      expect(await operatorId()).toBe(former.id);
      expect(grants).toHaveLength(1);
      expect(await exists(body.name)).toBe(given['taken'] === 'nameOrIssuer');
      if (approval !== undefined)
        expect(await admins.approvalStatus(approval)).toBe('approved');
    }
    return httpAnswer(response);
  }

  const asked = (title: string, given: Given, ends: string): Walk => [
    title,
    { given, events: ['SPLIT'], ends },
  ];
  const OTHER_REALM: Given = {
    path: 'otherRealm',
    deployment: 'alreadySplit',
  };
  it.each<Walk>([
    asked('gives the operator realm a realm of its own', {}, 'split'),
    asked(
      'refuses a role without realms.security',
      { caller: 'noPermission', ...NO_APPROVAL },
      'forbidden.no_permission'
    ),
    asked(
      'refuses a realm-local admin whose role lists realms.security',
      { ...OTHER_REALM, caller: 'realmLocalAdmin', ...NO_APPROVAL },
      'forbidden.no_permission'
    ),
    asked(
      'refuses a token of the write scope',
      { caller: 'writeScopeOnly', ...NO_APPROVAL },
      'insufficient_scope.no_security_scope'
    ),
    asked(
      'refuses a call without an approval',
      NO_APPROVAL,
      'approval_required.no_approval'
    ),
    asked(
      'finds no split under another realm',
      OTHER_REALM,
      'not_found.not_the_operator_realm'
    ),
    asked(
      'splits nothing on a process without the signer',
      { signer: 'absent' },
      'service_unavailable.no_signer'
    ),
    asked(
      'refuses an issuer that is no URL',
      { issuer: 'notUrl' },
      'unprocessable_content.issuer'
    ),
    asked(
      'refuses an issuer on a wildcard host',
      { issuer: 'notARealmHost' },
      'unprocessable_content.issuer'
    ),
    asked(
      'refuses a second split',
      { deployment: 'alreadySplit' },
      'conflict.operator_realm_split'
    ),
    asked(
      'refuses a host a realm has',
      { taken: 'host' },
      'already_exists.host'
    ),
    asked(
      'refuses a name a realm has',
      { taken: 'nameOrIssuer' },
      'already_exists.name_or_issuer'
    ),
  ])('%s', (_title, plan) => split.walk(plan, run));
});
