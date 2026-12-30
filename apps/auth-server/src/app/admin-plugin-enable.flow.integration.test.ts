import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks, type WalkPath } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
import {
  type AdminWalks,
  adminWalks,
  expectRefusal,
} from '../testing/admin-walks';
import {
  fixturePluginMethod,
  fixturePluginPackages,
} from '../testing/auth-method-plugins';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of `admin.plugin-enable` (graphs/flows/admin/plugin-enable) on the real server, with Postgres and
 * Redis: one fixture plugin, whose state in the realm is as the walk's `given` says.
 */

const { id: flowId, walk } = flowWalks('admin/plugin-enable');

type Given = WalkPath['given'];

const PLUGIN = 'corp';
const TYPE = 'corp_sso';
const PACKAGE = '@example/qauth-plugin-corp-sso';
const CONFIG = { issuer: 'https://idp.example', clientId: 'qauth' };

/** A request nothing refuses. */
const GRANTED: Given = {
  caller: 'securityAdmin',
  approval: 'approved',
  plugin: 'installed',
  stateMatch: 'current',
};

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let admins: AdminWalks;
  let realm: { readonly id: string; readonly host: string };

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        AUTH_METHOD_PLUGINS: PACKAGE,
        PLUGIN_API_ENABLED: 'true',
      },
      {
        // The server's own operation registry and admin routes.
        adminListener: async () => ({}),
        authMethodPlugins: {
          ...fixturePluginPackages({
            [PACKAGE]: {
              authMethod: fixturePluginMethod({ type: TYPE, id: PLUGIN }),
            },
          }),
        },
      }
    );
    admins = await adminWalks(booted.app, defined(booted.admin));
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    delete process.env['AUTH_METHOD_PLUGINS'];
    delete process.env['PLUGIN_API_ENABLED'];
  });

  const app = (): FastifyInstance => defined(booted).app;
  const plugins = () => app().repositories.realmAuthMethodPlugins;
  const stored = () => plugins().find(realm.id, PLUGIN);

  beforeEach(async (context) => {
    if (booted === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app());
    const { id, issuer } = await admins.operator();
    realm = { id, host: new URL(issuer).host };
  });

  /** An admin configures the plugin, its client secret sealed: the state is at version 1, off. */
  async function configure(): Promise<void> {
    const by = await admins.person();
    const sealed = await admins.call(by, {
      method: 'POST',
      path: `${realm.id}/secrets/seal`,
      body: {
        operation: 'plugins.update',
        member: '/secrets/clientSecret',
        params: { plugin: PLUGIN },
        value: 'integration-tests-only-not-a-secret',
      },
    });
    expect(sealed.statusCode, sealed.body).toBe(200);
    const answer = await admins.ask(realm.id, GRANTED, {
      operation: 'plugins.update',
      method: 'POST',
      path: `plugins/${PLUGIN}/config`,
      params: { plugin: PLUGIN },
      etag: '"0"',
      body: {
        version: 0,
        config: CONFIG,
        secrets: {
          clientSecret: { sealed: sealed.json<{ sealed: string }>().sealed },
        },
      },
    });
    expect(answer.statusCode, answer.body).toBe(200);
  }

  /** The state the enable meets. */
  async function stateOf({ stateOwner, config }: Given): Promise<void> {
    if (config === 'invalid') {
      await plugins().save(
        realm.id,
        PLUGIN,
        {
          enabled: false,
          config: { clientId: CONFIG.clientId },
          secrets: {},
          binding: { package: PACKAGE, type: TYPE },
        },
        null
      );
      return;
    }
    if (stateOwner === 'another') {
      await plugins().save(
        realm.id,
        PLUGIN,
        {
          enabled: true,
          config: CONFIG,
          secrets: {},
          binding: { package: '@example/another-plugin', type: TYPE },
        },
        null
      );
      return;
    }
    await configure();
  }

  /** Another admin renames the plugin's button: the state is another version. */
  async function moves(): Promise<void> {
    const { version } = defined(await stored());
    expect(
      await plugins().updateDisplay(
        realm.id,
        PLUGIN,
        { displayName: 'Corp' },
        version
      )
    ).toBeDefined();
  }

  /** Asks to turn the plugin on or off as `given` says; a refusal leaves the state as it was. */
  async function turn(
    verb: 'enable' | 'disable',
    given: Given
  ): Promise<LightMyRequestResponse> {
    const { version } = defined(await stored());
    const name = given['plugin'] === 'unknown' ? 'nowhere' : PLUGIN;
    let before = await stored();
    const response = await admins.ask(realm.id, given, {
      operation: `plugins.${verb}`,
      method: 'POST',
      path: `plugins/${name}/${verb}`,
      params: { plugin: name },
      body: {
        version: given['stateMatch'] === 'bodyMoved' ? version - 1 : version,
      },
      etag: `"${version}"`,
      meanwhile: async () => {
        if (given['stateMatch'] === 'moved') await moves();
        before = await stored();
      },
    });
    if (response.statusCode !== 200) expect(await stored()).toEqual(before);
    return response;
  }

  /** A browser asks for the plugin's callback, with no sign-in under way. */
  const callback = () =>
    app().inject({
      method: 'GET',
      url: `/upstream/${TYPE}/callback?state=x`,
      headers: { host: realm.host },
    });

  /** Turns the plugin on, which its routes show. */
  async function turnedOn(given: Given = GRANTED): Promise<void> {
    const response = await turn('enable', given);
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toMatchObject({ name: PLUGIN, enabled: true });
    expect(await stored()).toMatchObject({ enabled: true, config: CONFIG });
  }

  const start = (given: Given = {}): Given => ({
    ...GRANTED,
    stateOwner: 'installed',
    config: 'valid',
    ...given,
  });

  it.each([
    [
      'a role with no security permission',
      { caller: 'noSecurityRole', approval: 'missing' },
      'forbidden.no_permission',
    ],
    [
      'a token of the write scope',
      { caller: 'writeScopeOnly', approval: 'missing' },
      'insufficient_scope.no_security_scope',
    ],
    [
      'a plugin the server did not load, before it asks for an approval',
      { plugin: 'unknown', approval: 'missing' },
      'not_found.plugin_unknown',
    ],
    [
      'another version in If-Match, whatever was approved',
      { stateMatch: 'moved' },
      'precondition_failed.state_moved',
    ],
    [
      'another version in If-Match, before it asks for an approval',
      { stateMatch: 'moved', approval: 'missing' },
      'precondition_failed.state_moved',
    ],
    ['no approval', { approval: 'missing' }, 'approval_required.no_approval'],
    [
      'another version in the body, though it was approved',
      { stateMatch: 'bodyMoved' },
      'precondition_failed.state_moved',
    ],
    [
      'a state another package wrote',
      { stateOwner: 'another' },
      'bad_request.state_of_another_plugin',
    ],
    [
      'a config the plugin’s schema refuses',
      { config: 'invalid' },
      'bad_request.config_invalid',
    ],
  ] satisfies [string, Given, string][])(
    'does not turn a plugin on: %s',
    (_why, given, ends) =>
      walk({ given: start(given), events: ['ENABLE'], ends }, async (path) => {
        await stateOf(path.given);
        const response = await turn('enable', path.given);
        expectRefusal(ends, response);
        if (ends === 'bad_request.state_of_another_plugin')
          expect(response.body).toContain('(package_changed)');
        if (ends === 'bad_request.config_invalid')
          expect(response.body).toContain('config schema');
        expect((await callback()).statusCode).toBe(404);
        return httpAnswer(response);
      })
  );

  it('answers a plugin’s route as a path no route serves until the plugin is on', () =>
    walk(
      {
        given: start(),
        events: ['ROUTE_REQUEST'],
        ends: 'not_found.plugin_off',
      },
      async () => {
        await configure();
        expect((await stored())?.enabled).toBe(false);
        return httpAnswer(await callback());
      }
    ));

  it('hands a plugin’s route its requests once it is on', () =>
    walk(
      {
        given: start(),
        events: ['ENABLE', 'ROUTE_REQUEST'],
        ends: 'bad_request.no_pending_sign_in',
      },
      async () => {
        await configure();
        await turnedOn();
        const answer = await callback();
        expect(answer.body).toContain('We could not sign you in');
        return httpAnswer(answer);
      }
    ));

  it('turns a plugin off again and keeps its config', () =>
    walk(
      {
        given: start(),
        events: [
          'ENABLE',
          { event: 'DISABLE', then: { ...GRANTED } },
          'ROUTE_REQUEST',
        ],
        ends: 'not_found.plugin_off',
      },
      async () => {
        await configure();
        await turnedOn();
        expect((await callback()).statusCode).toBe(400);
        const off = await turn('disable', GRANTED);
        expect(off.statusCode, off.body).toBe(200);
        expect(off.json()).toMatchObject({ enabled: false, config: CONFIG });
        expect(await stored()).toMatchObject({
          enabled: false,
          config: CONFIG,
          secrets: { clientSecret: expect.any(String) },
        });
        return httpAnswer(await callback());
      }
    ));

  it.each([
    [
      'a role with no security permission',
      { caller: 'noSecurityRole', approval: 'missing' },
      'forbidden.no_permission',
    ],
    [
      'a token of the write scope',
      { caller: 'writeScopeOnly', approval: 'missing' },
      'insufficient_scope.no_security_scope',
    ],
    [
      'no approval, even for a plugin the server did not load',
      { plugin: 'unknown', approval: 'missing' },
      'approval_required.no_approval',
    ],
    [
      'a plugin the server did not load, though it was approved',
      { plugin: 'unknown' },
      'not_found.plugin_unknown',
    ],
    [
      'a state that moved since it was approved',
      { stateMatch: 'moved' },
      'precondition_failed.state_moved',
    ],
    [
      'another version in the body, though it was approved',
      { stateMatch: 'bodyMoved' },
      'precondition_failed.state_moved',
    ],
  ] satisfies [string, Given, string][])(
    'leaves a plugin on: %s',
    (_why, given, ends) => {
      const asked = { ...GRANTED, ...given };
      return walk(
        {
          given: start(),
          events: ['ENABLE', { event: 'DISABLE', then: asked }],
          ends,
        },
        async () => {
          await configure();
          await turnedOn();
          const response = await turn('disable', asked);
          expectRefusal(ends, response);
          expect((await callback()).statusCode).toBe(400);
          return httpAnswer(response);
        }
      );
    }
  );
});
