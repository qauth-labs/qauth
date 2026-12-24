import { describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

import { upstreamProviderCatalog } from './upstream-providers';

/**
 * What the catalog of a realm's upstream providers reads (#1507): the account
 * API, on the `api` role, lists and names providers, and its database user
 * may not read their configs. So neither the list nor a description reads a
 * whole row. The behaviour on a real database, each role on its own user, is
 * held by `database-users.integration.test.ts`.
 */

const REALM = '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b';

function summary(type: string, changes: Record<string, unknown> = {}) {
  return {
    type,
    displayName: 'Example Work',
    hidden: false,
    enabled: true,
    marksVerified: false,
    ...changes,
  };
}

function catalogOver(rows: ReturnType<typeof summary>[]) {
  const wholeRow = vi.fn(async () => {
    throw new Error('permission denied for table realm_upstream_providers');
  });
  const catalog = upstreamProviderCatalog({
    repositories: {
      realmUpstreamProviders: {
        listByRealm: wholeRow,
        find: wholeRow,
        listSummaries: async () => rows,
        findSummary: async (_realmId: string, type: string) =>
          rows.find((row) => row.type === type),
      },
    },
    // A process with the api role alone loads no AuthMethod plugin.
    authMethodPlugins: { installed: [] },
  } as never);
  return { catalog, wholeRow };
}

describe('upstreamProviderCatalog without the configs (#1507)', () => {
  it('lists the providers that are on and not hidden', async () => {
    const { catalog, wholeRow } = catalogOver([
      summary('oidc_work'),
      summary('oidc_hidden', { hidden: true }),
      summary('oidc_off', { enabled: false }),
    ]);

    expect(await catalog.offered(REALM)).toEqual([{ provider: 'oidc_work', name: 'Example Work' }]);
    expect(wholeRow).not.toHaveBeenCalled();
  });

  it('describes a provider that is on, hidden or not, and offers no context', async () => {
    const { catalog, wholeRow } = catalogOver([summary('oidc_hidden', { hidden: true })]);

    const provider = await catalog.describe(REALM, 'oidc_hidden');

    expect(provider).toMatchObject({
      entry: { provider: 'oidc_hidden', name: 'Example Work' },
      hidden: true,
      marksVerified: false,
      mapperKey: { providerType: 'oidc_hidden' },
    });
    expect(provider).not.toHaveProperty('context');
    expect(wholeRow).not.toHaveBeenCalled();
  });

  it('knows no provider that is off, is not the realm’s, or has a type no provider can have', async () => {
    const { catalog } = catalogOver([summary('oidc_off', { enabled: false })]);

    for (const type of ['oidc_off', 'oidc_other', 'corp_sso', 'Not A Type']) {
      expect(await catalog.describe(REALM, type), type).toBeUndefined();
    }
  });
});
