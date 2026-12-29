import { SYSTEM_SCOPES } from '@qauth-labs/shared-validation';
import { describe, expect, it, vi } from 'vitest';

import {
  grantRequestedScopes,
  scopeCeilingAt,
  withoutUngrantedResourceScopes,
} from './protected-resources';
import {
  catalogOf,
  catalogOpens,
  type CatalogScope,
  catalogScopeDisplay,
  scopeCatalogOf,
  scopesSupportedOf,
  scopesTheCatalogOpens,
  SYSTEM_SCOPE_CATALOG,
  withCatalogCeiling,
} from './scope-catalog';

const row = (
  scope: string,
  fields: Partial<CatalogScope> = {}
): CatalogScope => ({
  scope,
  text: { en: `Text of ${scope}` },
  sensitive: false,
  anyClient: true,
  clientIds: [],
  system: false,
  ...fields,
});

describe('catalogOf (#702)', () => {
  it('holds every system scope at QAuth’s text when the realm has no row', () => {
    expect([...SYSTEM_SCOPE_CATALOG.keys()]).toEqual(
      SYSTEM_SCOPES.map(({ scope }) => scope)
    );
    for (const entry of SYSTEM_SCOPES) {
      expect(SYSTEM_SCOPE_CATALOG.get(entry.scope)).toEqual({
        scope: entry.scope,
        text: entry.text,
        sensitive: false,
        anyClient: true,
        clientIds: [],
        system: true,
      });
    }
  });

  it('keeps only the text of a system scope’s row: it stays open and never sensitive', () => {
    const catalog = catalogOf([
      row('openid', {
        text: { en: 'Prove who you are' },
        sensitive: true,
        anyClient: false,
        clientIds: ['a'],
      }),
    ]);
    expect(catalog.get('openid')).toEqual({
      scope: 'openid',
      text: { en: 'Prove who you are' },
      sensitive: false,
      anyClient: true,
      clientIds: [],
      system: true,
    });
  });

  it('holds the realm’s own scopes as written, and never one of the reserved qauth: namespace', () => {
    const catalog = catalogOf([
      row('read:notes', {
        sensitive: true,
        anyClient: false,
        clientIds: ['app'],
      }),
      row('qauth:admin:read'),
      row('QAuth:admin:write'),
    ]);
    expect(catalog.get('read:notes')).toMatchObject({
      sensitive: true,
      anyClient: false,
      clientIds: ['app'],
      system: false,
    });
    expect(catalog.has('qauth:admin:read')).toBe(false);
    expect(catalog.has('QAuth:admin:write')).toBe(false);
  });
});

describe('catalogOpens and the client’s ceiling (#702)', () => {
  const catalog = catalogOf([
    row('read:notes', { anyClient: false, clientIds: ['app'] }),
    row('write:notes', { anyClient: false, clientIds: [] }),
    row('read:photos'),
  ]);

  it('opens a scope to every client, to the listed ones, and leaves one it does not hold to the client’s list', () => {
    expect(catalogOpens('read:photos', 'other', catalog)).toBe(true);
    expect(catalogOpens('read:notes', 'app', catalog)).toBe(true);
    expect(catalogOpens('read:notes', 'other', catalog)).toBe(false);
    expect(catalogOpens('write:notes', 'app', catalog)).toBe(false);
    expect(catalogOpens('openid', 'other', catalog)).toBe(true);
    expect(catalogOpens('unlisted:scope', 'other', catalog)).toBe(true);
  });

  it('matches exactly: no parameterized or case-folded match', () => {
    expect(catalogOpens('READ:NOTES', 'other', catalog)).toBe(true);
    expect(catalogOpens('read:notes:1', 'other', catalog)).toBe(true);
    expect(catalogOpens('read:notes', 'APP', catalog)).toBe(false);
  });

  it('narrows the client’s own list, never widens it', () => {
    expect(
      scopesTheCatalogOpens(
        ['openid', 'read:notes', 'write:notes', 'read:photos'],
        'other',
        catalog
      )
    ).toEqual(['openid', 'read:photos']);
    const client = {
      clientId: 'app',
      scopes: ['openid', 'read:notes', 'write:notes'],
      extra: 1,
    };
    const ceiling = withCatalogCeiling(client, catalog);
    expect(ceiling).toEqual({
      clientId: 'app',
      scopes: ['openid', 'read:notes'],
      extra: 1,
      catalogOpens: expect.any(Function),
    });
    // It carries the catalog's word for the client, which a resource-bound scope asks.
    expect(
      ['read:notes', 'write:notes', 'read:photos', 'unlisted'].map(
        ceiling.catalogOpens
      )
    ).toEqual([true, false, true, true]);
    // A scope open to the client but not on its own list stays off it.
    expect(
      withCatalogCeiling({ clientId: 'app', scopes: [] }, catalog).scopes
    ).toEqual([]);
  });
});

describe('a scope a registered resource defines and the catalog holds too (#702)', () => {
  const registered = [
    {
      resource: 'https://api.example.com',
      scopes: [
        {
          scope: 'docs:read',
          text: { en: 'Read your documents' },
          sensitive: false,
        },
      ],
      anyClient: true,
      clientIds: [],
    },
  ];
  const catalog = catalogOf([
    row('docs:read', { anyClient: false, clientIds: ['other-app'] }),
  ]);
  const resources = ['https://api.example.com'];

  it('is granted only when the resource and the catalog both open it to the client, on every path', () => {
    const closed = withCatalogCeiling({ clientId: 'app', scopes: [] }, catalog);
    const open = withCatalogCeiling(
      { clientId: 'other-app', scopes: [] },
      catalog
    );
    // At /oauth/authorize, the consent step and the device flows.
    expect(
      grantRequestedScopes('docs:read', closed, resources, registered)
    ).toEqual([]);
    expect(
      grantRequestedScopes('docs:read', open, resources, registered)
    ).toEqual(['docs:read']);
    // At a refresh: the ceiling the family's scopes are checked against.
    expect(scopeCeilingAt(closed, resources, registered)).toEqual([]);
    expect(scopeCeilingAt(open, resources, registered)).toEqual(['docs:read']);
    // At the code and device-code grants.
    expect(
      scopesTheCatalogOpens(
        withoutUngrantedResourceScopes(
          ['docs:read'],
          closed,
          resources,
          registered
        ),
        'app',
        catalog
      )
    ).toEqual([]);
    // A client the catalog does not narrow keeps the resource's rule alone.
    const plain = { clientId: 'app', scopes: [] };
    expect(
      grantRequestedScopes('docs:read', plain, resources, registered)
    ).toEqual(['docs:read']);
  });
});

describe('catalogScopeDisplay (#702)', () => {
  const catalog = catalogOf([
    row('read:notes', {
      text: {
        en: 'Read your notes',
        de: 'Notizen lesen',
        'pt-BR': 'Ler notas',
      },
      sensitive: true,
    }),
    row('bad:text', { text: { en: 'Read <script>' } }),
  ]);

  it('gives the text in the first locale held, by tag then by language, else English', () => {
    expect(catalogScopeDisplay('read:notes', catalog, ['pt-BR'])).toEqual({
      text: 'Ler notas',
      sensitive: true,
    });
    expect(
      catalogScopeDisplay('read:notes', catalog, ['de-CH', 'pt-BR'])?.text
    ).toBe('Notizen lesen');
    expect(catalogScopeDisplay('read:notes', catalog, ['fr'])?.text).toBe(
      'Read your notes'
    );
    expect(catalogScopeDisplay('read:notes', catalog, [])?.text).toBe(
      'Read your notes'
    );
  });

  it('leaves out a text the consent step cannot show, and is undefined for a scope it does not hold', () => {
    expect(catalogScopeDisplay('bad:text', catalog, [])).toEqual({
      text: undefined,
      sensitive: false,
    });
    expect(catalogScopeDisplay('unlisted', catalog, [])).toBeUndefined();
    expect(catalogScopeDisplay('constructor', catalog, [])).toBeUndefined();
  });
});

describe('scopesSupportedOf (#702)', () => {
  it('gives the list discovery gave before the catalog for the seeded catalog', () => {
    expect(scopesSupportedOf(SYSTEM_SCOPE_CATALOG)).toEqual([
      'openid',
      'profile',
      'email',
      'offline_access',
    ]);
  });

  it('adds the realm’s own scopes open to any client, sorted, and never the name of one open only to some', () => {
    expect(
      scopesSupportedOf(
        catalogOf([
          row('write:notes'),
          row('read:notes', { sensitive: true }),
          row('payroll:export', { anyClient: false, clientIds: ['payroll'] }),
          row('agent:custom'),
        ])
      )
    ).toEqual([
      'openid',
      'profile',
      'email',
      'offline_access',
      'read:notes',
      'write:notes',
    ]);
  });
});

describe('scopeCatalogOf (#702)', () => {
  it('reads the realm’s rows in the transaction given', async () => {
    const listByRealm = vi.fn(async () => [row('read:notes')]);
    const tx = {} as never;
    const catalog = await scopeCatalogOf(
      { repositories: { realmScopes: { listByRealm } } } as never,
      'realm-1',
      tx
    );
    expect(listByRealm).toHaveBeenCalledWith('realm-1', tx);
    expect(catalog.has('read:notes')).toBe(true);
    expect(catalog.has('openid')).toBe(true);
  });
});
