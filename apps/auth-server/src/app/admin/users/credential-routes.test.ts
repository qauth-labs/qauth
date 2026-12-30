import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

import { authMethodPluginDescriptions } from '../../helpers/auth-method-plugins';
import { removedCredentialMail } from './credential-routes';

/**
 * The notice of a credential an admin removed (#681), as the admin listener
 * writes it: it holds the plugins' manifests and none of their code (#950).
 * The removals themselves run against real containers in
 * `admin-user-credentials.integration.test.ts`.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';

const listByRealm = vi.fn();
const listPluginStates = vi.fn();
const server = {
  repositories: {
    realmUpstreamProviders: { listByRealm },
    realmAuthMethodPlugins: { listByRealm: listPluginStates },
  },
  authMethodPluginDescriptions: authMethodPluginDescriptions([
    {
      package: '@example/qauth-plugin-corp-sso',
      firstParty: false,
      kind: 'auth-method',
      contract: 'qauth-auth-method/1-rc.1',
      id: 'corp',
      type: 'corp_sso',
      displayName: 'Corp SSO',
      configSchema: { type: 'object', properties: {} },
      secretPaths: [],
    },
  ]),
} as unknown as Parameters<typeof removedCredentialMail>[0];

/** The mail for a removed credential of `providerType`. */
const mailOf = (providerType: string, upstream = true) =>
  removedCredentialMail(server, REALM, { providerType, upstream });

describe('the notice of a removed credential (#681, #950)', () => {
  beforeEach(() => {
    listByRealm
      .mockReset()
      .mockResolvedValue([{ type: 'oidc_corp', displayName: 'Corp ID' }]);
    listPluginStates.mockReset().mockResolvedValue([]);
  });

  it("names an upstream identity by the plugin's manifest or by the realm's provider", async () => {
    expect(await mailOf('corp_sso')).toEqual({
      template: 'upstream_unlinked',
      providerName: 'Corp SSO',
      by: 'admin',
    });
    expect(await mailOf('oidc_corp')).toMatchObject({
      providerName: 'Corp ID',
    });
  });

  it('names a plugin as the realm named it, when an admin did (#714)', async () => {
    const state = {
      pluginId: 'corp',
      pluginPackage: '@example/qauth-plugin-corp-sso',
      pluginType: 'corp_sso',
      displayName: 'Staff sign-in',
    };
    listPluginStates.mockResolvedValue([state]);
    expect(await mailOf('corp_sso')).toMatchObject({
      providerName: 'Staff sign-in',
    });
    // The state another package of the same id left names nothing.
    listPluginStates.mockResolvedValue([
      { ...state, pluginPackage: '@example/another' },
    ]);
    expect(await mailOf('corp_sso')).toMatchObject({
      providerName: 'Corp SSO',
    });
  });

  it('names it by its type when no provider has one, or the names cannot be read', async () => {
    expect(await mailOf('gone_sso')).toMatchObject({
      providerName: 'gone_sso',
    });
    listByRealm.mockRejectedValue(new Error('the database is gone'));
    expect(await mailOf('oidc_corp')).toMatchObject({
      providerName: 'oidc_corp',
    });
  });

  it('has a template of its own for a passkey, an authenticator app and a wallet', async () => {
    expect(await mailOf('webauthn', false)).toEqual({
      template: 'passkey_removed',
      by: 'admin',
    });
    expect(await mailOf('totp', false)).toEqual({
      template: 'totp_removed',
      by: 'admin',
    });
    expect(await mailOf('wallet', false)).toEqual({
      template: 'admin_account_change',
      change: 'wallet_unlinked',
    });
  });
});
