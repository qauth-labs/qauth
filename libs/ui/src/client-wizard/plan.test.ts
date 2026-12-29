import { describe, expect, it } from 'vitest';

import {
  APP_PROFILES,
  APP_TYPES,
  type AppType,
  environmentsWithin,
  isAppType,
  isSecretMethod,
} from './app-types';
import {
  type AppDetails,
  type AppHost,
  detailsFor,
  detailsProblems,
  linesOf,
  planOf,
  redirectUriProblem,
  scopesOf,
  showsSecret,
} from './plan';

/** The developer portal: the developer API sets none of the operator's settings. */
const PORTAL: AppHost = {
  environments: ['production'],
  setsDpop: false,
  setsAgent: false,
  setsKeys: false,
};

/** The admin console of a realm whose ceiling is development. */
const CONSOLE: AppHost = {
  environments: environmentsWithin('development'),
  setsDpop: true,
  setsAgent: true,
  setsKeys: true,
};

/** A redirect URI of each form a client signs users in through. */
const REDIRECT: Record<AppType, string> = {
  web: 'https://notes.example.com/callback',
  spa: 'https://notes.example.com/callback',
  native: 'com.example.notes:/callback',
  'mcp-server': '',
  agent: 'https://agent.example.com/callback',
  machine: '',
};

/** A machine client asks for a scope of the API it calls; the other answers keep theirs. */
const SCOPES: Partial<Record<AppType, string>> = { machine: 'notes:read' };

function filled(
  type: AppType,
  host: AppHost,
  change: Partial<AppDetails> = {}
): AppDetails {
  const scopes = SCOPES[type];
  return {
    ...detailsFor(type, host),
    name: 'Notes',
    redirectUris: REDIRECT[type],
    ...(scopes === undefined ? {} : { scopes }),
    ...change,
  };
}

describe('the answers to "What are you building?"', () => {
  it('are the six of ADR-020 §3, in its order', () => {
    expect(APP_TYPES).toEqual([
      'web',
      'spa',
      'native',
      'mcp-server',
      'agent',
      'machine',
    ]);
    expect(isAppType('spa')).toBe(true);
    expect(isAppType('Spa')).toBe(false);
    expect(isAppType(undefined)).toBe(false);
  });

  it('make no client for an MCP server, which is registered as a resource server', () => {
    expect(APP_PROFILES['mcp-server']).toBeNull();
    expect(
      planOf('mcp-server', detailsFor('mcp-server', PORTAL), PORTAL)
    ).toBeUndefined();
    expect(
      detailsProblems('mcp-server', detailsFor('mcp-server', PORTAL), PORTAL)
    ).toEqual([]);
  });
});

describe('each answer’s client payload', () => {
  // The payload each answer produces with its defaults, on the developer portal: the issue's
  // first acceptance criterion.
  it.each([
    [
      'web',
      {
        redirectUris: ['https://notes.example.com/callback'],
        scopes: ['openid', 'profile', 'email'],
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
        tokenEndpointAuthMethod: 'client_secret_basic',
        dpopBoundAccessTokens: false,
        isAgent: false,
        forTheAdmin: [],
      },
    ],
    [
      'spa',
      {
        redirectUris: ['https://notes.example.com/callback'],
        scopes: ['openid', 'profile', 'email'],
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
        tokenEndpointAuthMethod: 'none',
        dpopBoundAccessTokens: false,
        isAgent: false,
        forTheAdmin: ['dpop'],
      },
    ],
    [
      'native',
      {
        redirectUris: ['com.example.notes:/callback'],
        scopes: ['openid', 'profile', 'email'],
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
        tokenEndpointAuthMethod: 'none',
        dpopBoundAccessTokens: false,
        isAgent: false,
        forTheAdmin: ['dpop'],
      },
    ],
    [
      'agent',
      {
        redirectUris: ['https://agent.example.com/callback'],
        scopes: ['openid', 'profile'],
        grantTypes: [
          'authorization_code',
          'refresh_token',
          'urn:ietf:params:oauth:grant-type:token-exchange',
        ],
        responseTypes: ['code'],
        tokenEndpointAuthMethod: 'private_key_jwt',
        dpopBoundAccessTokens: false,
        isAgent: false,
        forTheAdmin: ['dpop', 'agent', 'keys'],
      },
    ],
    [
      'machine',
      {
        redirectUris: [],
        scopes: ['notes:read'],
        grantTypes: ['client_credentials'],
        responseTypes: [],
        tokenEndpointAuthMethod: 'client_secret_basic',
        dpopBoundAccessTokens: false,
        isAgent: false,
        forTheAdmin: [],
      },
    ],
  ] as const)('%s', (type, expected) => {
    const details = filled(type, PORTAL);
    expect(detailsProblems(type, details, PORTAL)).toEqual([]);
    expect(planOf(type, details, PORTAL)).toEqual({
      type,
      name: 'Notes',
      description: null,
      requirePkce: true,
      environment: 'production',
      jwksUri: null,
      ...expected,
    });
  });

  it('sets on the admin console what the portal leaves to the realm’s admin', () => {
    const agent = planOf(
      'agent',
      filled('agent', CONSOLE, {
        jwksUri: 'https://agent.example.com/jwks.json',
      }),
      CONSOLE
    );
    expect(agent).toMatchObject({
      dpopBoundAccessTokens: true,
      isAgent: true,
      jwksUri: 'https://agent.example.com/jwks.json',
      environment: 'production',
      forTheAdmin: [],
    });
    const spa = planOf(
      'spa',
      filled('spa', CONSOLE, { environment: 'development' }),
      CONSOLE
    );
    // Recommended, so offered switched on; the person may switch it off.
    expect(spa).toMatchObject({
      dpopBoundAccessTokens: true,
      environment: 'development',
    });
    expect(
      planOf('spa', filled('spa', CONSOLE, { dpop: false }), CONSOLE)
        ?.dpopBoundAccessTokens
    ).toBe(false);
  });

  it('keeps the description, and drops repeated and empty lines and scopes', () => {
    const plan = planOf(
      'web',
      filled('web', PORTAL, {
        description: '  Notes for the team ',
        redirectUris:
          'https://notes.example.com/callback\n\n  https://notes.example.com/callback \nhttps://notes.example.com/cb2',
        scopes: 'openid, email  openid',
      }),
      PORTAL
    );
    expect(plan).toMatchObject({
      description: 'Notes for the team',
      redirectUris: [
        'https://notes.example.com/callback',
        'https://notes.example.com/cb2',
      ],
      scopes: ['openid', 'email'],
    });
  });

  it('takes the chosen secret method of a web app or a machine client', () => {
    expect(
      planOf(
        'web',
        filled('web', PORTAL, { authMethod: 'client_secret_post' }),
        PORTAL
      )?.tokenEndpointAuthMethod
    ).toBe('client_secret_post');
    expect(
      planOf(
        'machine',
        filled('machine', PORTAL, { authMethod: 'private_key_jwt' }),
        PORTAL
      )
    ).toMatchObject({
      tokenEndpointAuthMethod: 'private_key_jwt',
      forTheAdmin: ['keys'],
    });
  });

  it('never lets a public client hold a secret', () => {
    for (const type of ['spa', 'native'] as const) {
      const plan = planOf(
        type,
        filled(type, PORTAL, { authMethod: 'client_secret_basic' }),
        PORTAL
      );
      expect(plan?.tokenEndpointAuthMethod).toBe('none');
    }
  });

  it('gives every client that signs users in PKCE, and the environment the host allows', () => {
    for (const type of APP_TYPES) {
      const plan = planOf(
        type,
        filled(type, PORTAL, { environment: 'development' }),
        PORTAL
      );
      if (plan === undefined) continue;
      expect(plan.requirePkce).toBe(true);
      // The portal allows production alone: a laxer choice never reaches the payload.
      expect(plan.environment).toBe('production');
    }
  });
});

describe('an agent answer', () => {
  // The issue's second acceptance criterion: an agent never gets a client secret method.
  it('offers private_key_jwt alone, never a client secret method', () => {
    const profile = APP_PROFILES.agent;
    expect(profile?.authMethods).toEqual(['private_key_jwt']);
    expect(profile?.authMethods.some(isSecretMethod)).toBe(false);
  });

  it('keeps private_key_jwt whatever method its details name', () => {
    for (const method of [
      'client_secret_basic',
      'client_secret_post',
      'none',
    ] as const) {
      for (const host of [PORTAL, CONSOLE]) {
        const plan = planOf(
          'agent',
          filled('agent', host, { authMethod: method }),
          host
        );
        expect(plan?.tokenEndpointAuthMethod).toBe('private_key_jwt');
        expect(plan && showsSecret(plan)).toBe(false);
      }
    }
  });
});

describe('the redirect URI rules', () => {
  it('ask a browser-based app for https, and take a loopback URL in development alone', () => {
    expect(
      redirectUriProblem('https://app.example.com/cb', 'web', 'production')
    ).toBeUndefined();
    expect(
      redirectUriProblem('http://localhost:3000/cb', 'web', 'development')
    ).toBeUndefined();
    expect(
      redirectUriProblem('http://127.0.0.1:3000/cb', 'web', 'development')
    ).toBeUndefined();
    expect(
      redirectUriProblem('http://localhost:3000/cb', 'web', 'staging')
    ).toBe('redirect-loopback');
    expect(redirectUriProblem('http://[::1]/cb', 'web', 'production')).toBe(
      'redirect-loopback'
    );
    expect(
      redirectUriProblem('http://app.example.com/cb', 'web', 'development')
    ).toBe('redirect-https');
    expect(
      redirectUriProblem('com.example.app:/cb', 'web', 'development')
    ).toBe('redirect-https');
  });

  it('take a native app’s private-use scheme, loopback URL or claimed https URL in any environment', () => {
    for (const uri of [
      'com.example.app:/callback',
      'http://127.0.0.1/callback',
      'http://localhost:8765/callback',
      'https://app.example.com/callback',
    ]) {
      expect(
        redirectUriProblem(uri, 'native', 'production'),
        uri
      ).toBeUndefined();
    }
    expect(redirectUriProblem('myapp:/callback', 'native', 'production')).toBe(
      'redirect-native'
    );
    expect(
      redirectUriProblem('javascript:alert(1)', 'native', 'production')
    ).toBe('redirect-native');
    expect(
      redirectUriProblem('http://app.example.com/cb', 'native', 'production')
    ).toBe('redirect-native');
  });

  it('refuse a fragment, a relative URI and a URI past its bound', () => {
    expect(
      redirectUriProblem('https://app.example.com/cb#x', 'web', 'production')
    ).toBe('redirect-fragment');
    expect(redirectUriProblem('/callback', 'web', 'production')).toBe(
      'redirect-invalid'
    );
    expect(
      redirectUriProblem('https://app example.com/cb', 'web', 'production')
    ).toBe('redirect-invalid');
    expect(
      redirectUriProblem(
        `https://a.example.com/${'x'.repeat(2000)}`,
        'web',
        'production'
      )
    ).toBe('redirect-too-long');
  });
});

describe('the details’ problems', () => {
  it('ask for a name, a redirect URI of each client that signs users in, and a machine client’s scope', () => {
    expect(detailsProblems('spa', detailsFor('spa', PORTAL), PORTAL)).toEqual([
      { field: 'name', code: 'name-required' },
      { field: 'redirectUris', code: 'redirect-required' },
    ]);
    // The server issues a client credentials token with no scope to no one (scope_required).
    expect(
      detailsProblems('machine', detailsFor('machine', PORTAL), PORTAL)
    ).toEqual([
      { field: 'name', code: 'name-required' },
      { field: 'scopes', code: 'scopes-required' },
    ]);
    expect(
      detailsProblems('spa', filled('spa', PORTAL, { scopes: '' }), PORTAL),
      'a client that signs people in may hold none'
    ).toEqual([]);
  });

  it('name the first redirect URI that breaks a rule', () => {
    expect(
      detailsProblems(
        'web',
        filled('web', PORTAL, {
          redirectUris: 'https://ok.example.com/cb\nhttp://localhost:3000/cb',
        }),
        PORTAL
      )
    ).toEqual([
      {
        field: 'redirectUris',
        code: 'redirect-loopback',
        uri: 'http://localhost:3000/cb',
      },
    ]);
  });

  it('bound the lists as the developer API does', () => {
    const many = Array.from(
      { length: 21 },
      (_, i) => `https://a${i}.example.com/cb`
    ).join('\n');
    expect(
      detailsProblems(
        'web',
        filled('web', PORTAL, { redirectUris: many }),
        PORTAL
      )
    ).toEqual([{ field: 'redirectUris', code: 'redirect-too-many' }]);
    const scopes = Array.from({ length: 101 }, (_, i) => `s${i}`).join(' ');
    expect(
      detailsProblems('machine', filled('machine', PORTAL, { scopes }), PORTAL)
    ).toEqual([{ field: 'scopes', code: 'scopes-too-many' }]);
    expect(
      detailsProblems(
        'machine',
        filled('machine', PORTAL, { name: 'x'.repeat(256) }),
        PORTAL
      )
    ).toEqual([{ field: 'name', code: 'name-too-long' }]);
  });

  it('ask the admin console for an https JWKS URL when it takes one', () => {
    expect(
      detailsProblems(
        'agent',
        filled('agent', CONSOLE, { jwksUri: 'http://k.example.com' }),
        CONSOLE
      )
    ).toEqual([{ field: 'jwksUri', code: 'jwks-uri' }]);
    // The admin API registers a private_key_jwt client only with its keys, so the URL is needed.
    expect(detailsProblems('agent', filled('agent', CONSOLE), CONSOLE)).toEqual(
      [{ field: 'jwksUri', code: 'jwks-uri-required' }]
    );
    // The portal asks for none, so a stray value is no problem and never sent.
    const portal = filled('agent', PORTAL, { jwksUri: 'http://k.example.com' });
    expect(detailsProblems('agent', portal, PORTAL)).toEqual([]);
    expect(planOf('agent', portal, PORTAL)?.jwksUri).toBeNull();
  });
});

describe('the helpers', () => {
  it('read lists one per line and scopes by spaces or commas', () => {
    expect(linesOf(' a \n\r\nb\na')).toEqual(['a', 'b']);
    expect(scopesOf(' openid,email\nprofile ')).toEqual([
      'openid',
      'email',
      'profile',
    ]);
  });

  it('keep a realm’s clients within its environment ceiling', () => {
    expect(environmentsWithin('development')).toEqual([
      'development',
      'staging',
      'production',
    ]);
    expect(environmentsWithin('staging')).toEqual(['staging', 'production']);
    expect(environmentsWithin('production')).toEqual(['production']);
  });

  it('start a client in the strictest environment the host allows', () => {
    expect(detailsFor('web', CONSOLE).environment).toBe('production');
    expect(detailsFor('web', { ...PORTAL, environments: [] }).environment).toBe(
      'production'
    );
  });
});
