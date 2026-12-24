import type { RealmAuthMethodPlugin, RealmUpstreamProvider } from '@qauth-labs/fastify-plugin-db';
import { describe, expect, it, vi } from 'vitest';

import { fixturePluginMethod } from '../../testing/auth-method-plugins';
import { upstreamProviderIconDigest } from './upstream-provider-icons';
import { upstreamProviderCatalog, type UpstreamProviderServer } from './upstream-providers';

/**
 * The providers a realm's sign-in lists and reaches (#639, #714): generic
 * ones and plugins in one order, with their icons, none that is hidden, off or
 * without the client secret it needs.
 */

const REALM_ID = 'realm-1';
const ISSUER = 'https://realm.example';
const PACKAGE = '@example/corp-sso';
const WITH_SECRET = {
  issuer: 'https://idp.example',
  clientAuthentication: {
    method: 'client_secret_basic',
    clientSecretSealed: 'sealed',
    clientSecretDestination: 'd'.repeat(64),
  },
};

const generic = (type: string, over: Partial<RealmUpstreamProvider> = {}) =>
  ({
    id: `id-${type}`,
    realmId: REALM_ID,
    type,
    displayName: type.slice(5),
    displayOrder: 0,
    enabled: true,
    hidden: false,
    marksVerified: true,
    iconName: null,
    iconSha256: null,
    config: WITH_SECRET,
    ...over,
  }) as unknown as RealmUpstreamProvider;

const pluginState = (over: Partial<RealmAuthMethodPlugin> = {}) =>
  ({
    realmId: REALM_ID,
    pluginId: 'corp-sso',
    pluginPackage: PACKAGE,
    pluginType: 'corp_sso',
    enabled: true,
    displayName: null,
    displayOrder: 0,
    hidden: false,
    marksVerified: true,
    iconName: null,
    iconSha256: null,
    createdAt: 1,
    ...over,
  }) as unknown as RealmAuthMethodPlugin;

function catalogOf(
  rows: readonly RealmUpstreamProvider[],
  state?: RealmAuthMethodPlugin,
  issuer = ISSUER
) {
  const plugin = {
    id: 'corp-sso',
    type: 'corp_sso',
    package: PACKAGE,
    method: fixturePluginMethod({ type: 'corp_sso' }),
  };
  const findRealm = vi.fn(async () => ({ id: REALM_ID, issuer }));
  const catalog = upstreamProviderCatalog({
    authMethodPlugins: {
      installed: [plugin],
      ofType: (type: string) => (type === plugin.type ? plugin : undefined),
    },
    repositories: {
      realms: { findById: findRealm },
      realmAuthMethodPlugins: { find: async () => state },
      realmUpstreamProviders: {
        listByRealm: async () => rows,
        find: async (_realmId: string, type: string) => rows.find((row) => row.type === type),
      },
    },
  } as unknown as UpstreamProviderServer);
  return { catalog, findRealm };
}

const listed = async (catalog: ReturnType<typeof catalogOf>['catalog']) =>
  (await catalog.offered(REALM_ID)).map(({ provider }) => provider);

describe('the providers a sign-in lists', () => {
  it('stand in the realm’s order, the plugins among the generic ones', async () => {
    const rows = [
      generic('oidc_a', { displayOrder: 3 }),
      generic('oidc_b', { displayOrder: 1 }),
      generic('oidc_c', { displayOrder: 1 }),
    ];
    expect(await listed(catalogOf(rows, pluginState({ displayOrder: 2 })).catalog)).toEqual([
      'oidc_b',
      'oidc_c',
      'corp_sso',
      'oidc_a',
    ]);
  });

  it('list the generic ones first while no order is set', async () => {
    const rows = [generic('oidc_b'), generic('oidc_a')];
    expect(await listed(catalogOf(rows, pluginState()).catalog)).toEqual([
      'oidc_a',
      'oidc_b',
      'corp_sso',
    ]);
  });

  it('leave out one that is hidden, off or without what it authenticates with', async () => {
    const unusable = {
      issuer: 'https://idp.example',
      clientAuthentication: { method: 'client_secret_post' },
    } as unknown as RealmUpstreamProvider['config'];
    // No operation makes the key this one would sign with.
    const keyless = {
      issuer: 'https://idp.example',
      clientAuthentication: { method: 'private_key_jwt', signingAlgorithm: 'RS256' },
    } as unknown as RealmUpstreamProvider['config'];
    const { catalog } = catalogOf(
      [
        generic('oidc_hidden', { hidden: true }),
        generic('oidc_off', { enabled: false }),
        generic('oidc_secretless', { config: unusable }),
        generic('oidc_keyless', { config: keyless }),
        generic('oidc_ready'),
      ],
      pluginState({ hidden: true })
    );
    expect(await listed(catalog)).toEqual(['oidc_ready']);
    // The routing parameter still reaches the hidden ones, and only those.
    expect(await catalog.find(REALM_ID, 'oidc_hidden')).toMatchObject({ hidden: true });
    expect(await catalog.find(REALM_ID, 'corp_sso')).toMatchObject({ hidden: true });
    expect(await catalog.find(REALM_ID, 'oidc_off')).toBeUndefined();
    expect(await catalog.find(REALM_ID, 'oidc_secretless')).toBeUndefined();
    expect(await catalog.find(REALM_ID, 'oidc_keyless')).toBeUndefined();
  });
});

describe('a provider’s icon and name', () => {
  it('are the ones the admin set, the icon on the realm’s origin', async () => {
    const icon = { iconName: 'building', iconSha256: null };
    const { catalog } = catalogOf(
      [generic('oidc_corp', icon)],
      pluginState({ displayName: 'Staff sign-in' })
    );
    expect(await catalog.offered(REALM_ID)).toEqual([
      {
        provider: 'oidc_corp',
        name: 'corp',
        icon: `${ISSUER}/interaction/v1-rc.0/upstream/oidc_corp/icon/${upstreamProviderIconDigest(icon)}`,
      },
      { provider: 'corp_sso', name: 'Staff sign-in' },
    ]);
  });

  it('read the realm only for an icon, and show none on a realm without https', async () => {
    const plain = catalogOf([generic('oidc_corp')]);
    await plain.catalog.offered(REALM_ID);
    expect(plain.findRealm).not.toHaveBeenCalled();

    const http = catalogOf(
      [generic('oidc_corp', { iconName: 'key' })],
      undefined,
      'http://localhost'
    );
    expect(await http.catalog.offered(REALM_ID)).toEqual([{ provider: 'oidc_corp', name: 'corp' }]);
  });
});

it('gives a provider created again under its alias another trust', async () => {
  const before = await catalogOf([generic('oidc_corp')]).catalog.find(REALM_ID, 'oidc_corp');
  const again = await catalogOf([generic('oidc_corp', { id: 'other' })]).catalog.find(
    REALM_ID,
    'oidc_corp'
  );
  expect(before?.trust).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(again?.trust).not.toBe(before?.trust);
});
