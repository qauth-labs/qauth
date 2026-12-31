import { afterEach, describe, expect, it, vi } from 'vitest';

const { ENV } = vi.hoisted(() => ({ ENV: { DYNAMIC_CLIENT_BADGE_DAYS: 30 } }));
vi.mock('../../config/env', () => ({ env: ENV }));

import {
  administrativeConsentFor,
  administrativeConsentScopes,
  administrativeConsentStands,
  canSkipConsent as canSkipConsentAt,
  describeDuration,
  filterRequestedScopes,
  forcesLoginPrompt,
  isDynamicClientWithinBadgeWindow,
  isNewClient,
  isScopeSubset,
  type NewClientSource,
  type OAuthClientLike,
  type OAuthConsentLike,
} from './consent';
import { evaluateStepUp } from './step-up';

function client(overrides: Partial<OAuthClientLike> = {}): OAuthClientLike {
  return {
    scopes: ['read:foo', 'write:foo', 'email'],
    dynamicRegisteredAt: null,
    isAgent: false,
    managementApiAccess: null,
    firstPartyProfile: null,
    firstPartyPolicy: null,
    tokenEndpointAuthMethod: 'client_secret_basic',
    grantTypes: ['authorization_code', 'refresh_token'],
    developerId: null,
    metadata: null,
    ...overrides,
  };
}

/** {@link canSkipConsentAt} for a code that goes to a web host. */
const canSkipConsent = (
  stored: Parameters<typeof canSkipConsentAt>[0],
  of: OAuthClientLike,
  scopes: string[],
  resources: readonly string[],
  userConsentOnly?: readonly string[]
): boolean =>
  canSkipConsentAt(
    stored,
    of,
    scopes,
    resources,
    'https://app.example/callback',
    userConsentOnly
  );

/** An operator-flagged `web_redirect` client, such as the portal (ADR-017 Decision 2). */
function webRedirect(
  overrides: Partial<OAuthClientLike> = {}
): OAuthClientLike {
  return client({
    firstPartyProfile: 'web_redirect',
    tokenEndpointAuthMethod: 'private_key_jwt',
    ...overrides,
  });
}

/** An operator-flagged `native_backend` client with the default policy. */
function nativeBackend(
  overrides: Partial<OAuthClientLike> = {}
): OAuthClientLike {
  return client({
    firstPartyProfile: 'native_backend',
    firstPartyPolicy: { flows: ['login'] },
    tokenEndpointAuthMethod: 'private_key_jwt',
    ...overrides,
  });
}

function consent(overrides: Partial<OAuthConsentLike> = {}): OAuthConsentLike {
  return {
    scopes: ['read:foo'],
    resourceScopes: {},
    revokedAt: null,
    ...overrides,
  };
}

describe('isScopeSubset', () => {
  it('empty requested is always covered', () => {
    expect(isScopeSubset([], [])).toBe(true);
    expect(isScopeSubset([], ['read:foo'])).toBe(true);
  });

  it('exact match', () => {
    expect(isScopeSubset(['a', 'b'], ['a', 'b'])).toBe(true);
  });

  it('requested is proper subset of granted', () => {
    expect(isScopeSubset(['a'], ['a', 'b', 'c'])).toBe(true);
  });

  it('missing any scope fails', () => {
    expect(isScopeSubset(['a', 'x'], ['a', 'b'])).toBe(false);
  });
});

describe('filterRequestedScopes', () => {
  it('drops scopes not on the client allowlist', () => {
    expect(filterRequestedScopes('read:foo write:bar email', client())).toEqual(
      ['read:foo', 'email']
    );
  });

  it('de-duplicates and preserves request order', () => {
    expect(filterRequestedScopes('email read:foo email', client())).toEqual([
      'email',
      'read:foo',
    ]);
  });

  it('handles missing scope parameter', () => {
    expect(filterRequestedScopes(undefined, client())).toEqual([]);
    expect(filterRequestedScopes('', client())).toEqual([]);
  });
});

describe('isDynamicClientWithinBadgeWindow', () => {
  it('null dynamicRegisteredAt is never new', () => {
    expect(
      isDynamicClientWithinBadgeWindow(client({ dynamicRegisteredAt: null }))
    ).toBe(false);
  });

  it('recently registered is new', () => {
    expect(
      isDynamicClientWithinBadgeWindow(
        client({ dynamicRegisteredAt: Date.now() - 1 * 24 * 60 * 60 * 1000 })
      )
    ).toBe(true);
  });

  it('old registration is not new', () => {
    expect(
      isDynamicClientWithinBadgeWindow(
        client({ dynamicRegisteredAt: Date.now() - 365 * 24 * 60 * 60 * 1000 })
      )
    ).toBe(false);
  });
});

describe('isNewClient (#150, #1870)', () => {
  const DAY = 24 * 60 * 60 * 1000;
  const YESTERDAY = () => Date.now() - DAY;
  const A_YEAR_AGO = () => Date.now() - 365 * DAY;

  /** A client known by the URL of its metadata document, stored at `createdAt`. */
  const cimd = (createdAt: number | null): NewClientSource => ({
    metadata: { registrationType: 'cimd' },
    dynamicRegisteredAt: null,
    createdAt,
  });
  /** A client that registered itself at `at`. */
  const dynamic = (at: number): NewClientSource => ({
    metadata: { registrationType: 'dynamic' },
    dynamicRegisteredAt: at,
    createdAt: at,
  });

  afterEach(() => {
    ENV.DYNAMIC_CLIENT_BADGE_DAYS = 30;
  });

  it('marks a client known by its URL that the realm stored yesterday, and not one stored a year ago', () => {
    expect(isNewClient(cimd(YESTERDAY()))).toBe(true);
    expect(isNewClient(cimd(A_YEAR_AGO()))).toBe(false);
  });

  it('ends the mark when the days are over', () => {
    expect(isNewClient(cimd(Date.now() - 30 * DAY + 60_000))).toBe(true);
    expect(isNewClient(cimd(Date.now() - 30 * DAY))).toBe(false);
  });

  it('marks a client that registered itself by its registration', () => {
    expect(isNewClient(dynamic(YESTERDAY()))).toBe(true);
    expect(isNewClient(dynamic(A_YEAR_AGO()))).toBe(false);
  });

  it('marks none with DYNAMIC_CLIENT_BADGE_DAYS=0', () => {
    ENV.DYNAMIC_CLIENT_BADGE_DAYS = 0;
    expect(isNewClient(cimd(YESTERDAY()))).toBe(false);
    expect(isNewClient(cimd(Date.now()))).toBe(false);
    expect(isNewClient(dynamic(YESTERDAY()))).toBe(false);
  });

  it('never marks a client that the operator or a developer registered', () => {
    for (const metadata of [null, {}, { logo_uri: 'https://x.example/l.png' }])
      expect(
        isNewClient({
          metadata,
          dynamicRegisteredAt: null,
          createdAt: Date.now(),
        })
      ).toBe(false);
  });

  it('marks no client whose row is gone', () => {
    expect(isNewClient({ ...cimd(null), metadata: null })).toBe(false);
    expect(isNewClient(cimd(null))).toBe(false);
  });
});

describe('canSkipConsent', () => {
  it('missing consent always requires prompt', () => {
    expect(canSkipConsent(undefined, client(), ['read:foo'], [])).toBe(false);
  });

  it('revoked consent requires prompt', () => {
    expect(
      canSkipConsent(
        consent({ revokedAt: Date.now() - 1000 }),
        client(),
        ['read:foo'],
        []
      )
    ).toBe(false);
  });

  it('exceeded scopes require prompt', () => {
    expect(
      canSkipConsent(
        consent({ scopes: ['read:foo'] }),
        client(),
        ['write:foo'],
        []
      )
    ).toBe(false);
  });

  it('subset scopes skip prompt', () => {
    expect(
      canSkipConsent(
        consent({ scopes: ['read:foo', 'email'] }),
        client(),
        ['email'],
        []
      )
    ).toBe(true);
  });

  it('dynamic client inside badge window forces re-consent', () => {
    const c = client({
      dynamicRegisteredAt: Date.now() - 1 * 24 * 60 * 60 * 1000,
    });
    expect(
      canSkipConsent(consent({ scopes: ['email'] }), c, ['email'], [])
    ).toBe(false);
  });

  // The server verified the address such a client comes from, so what the
  // person allowed is still what asks (#1870).
  it('a new client known by its URL is marked, and still skips the prompt', () => {
    const c = {
      ...client({
        metadata: { registrationType: 'cimd' },
        tokenEndpointAuthMethod: 'none',
      }),
      createdAt: Date.now() - 1 * 24 * 60 * 60 * 1000,
    };
    expect(isNewClient(c)).toBe(true);
    expect(
      canSkipConsent(consent({ scopes: ['email'] }), c, ['email'], [])
    ).toBe(true);
  });

  // RFC 8707: a `resource` becomes the token's `aud`. A remembered grant
  // covers the resource servers the user approved, not any the client names.
  const A = 'https://a.example/mcp';
  const B = 'https://b.example/mcp';

  it('scopes approved for every requested resource skip prompt', () => {
    const stored = consent({
      resourceScopes: { [A]: ['read:foo'], [B]: ['read:foo'] },
    });
    expect(canSkipConsent(stored, client(), ['read:foo'], [B])).toBe(true);
    expect(canSkipConsent(stored, client(), ['read:foo'], [A, B])).toBe(true);
  });

  it('a resource the user never approved requires prompt, even with covered scopes', () => {
    const stored = consent({ resourceScopes: { [A]: ['read:foo'] } });
    expect(canSkipConsent(stored, client(), ['read:foo'], [B])).toBe(false);
    expect(canSkipConsent(stored, client(), ['read:foo'], [A, B])).toBe(false);
    // An empty scope set is a subset of anything; it still names the `aud`.
    expect(canSkipConsent(stored, client(), [], [B])).toBe(false);
    // A grant that recorded no resource covers none.
    expect(canSkipConsent(consent(), client(), ['read:foo'], [A])).toBe(false);
  });

  it('a scope approved for another resource only requires prompt', () => {
    const stored = consent({
      scopes: ['email', 'read:foo'],
      resourceScopes: { [A]: ['read:foo'], [B]: ['email'] },
    });
    expect(canSkipConsent(stored, client(), ['read:foo'], [B])).toBe(false);
  });

  it('matches a resource exactly, never through the prototype', () => {
    expect(canSkipConsent(consent(), client(), [], ['constructor'])).toBe(
      false
    );
  });

  // ADR-015 Decision 11 (#845): every authorization of an agent shows the
  // screen, which names it as an agent and says how long it may keep working.
  it('never skips the screen for an agent client, even under a covering consent', () => {
    const covering = consent({
      scopes: ['read:foo', 'email'],
      resourceScopes: { [A]: ['email'] },
    });
    const agent = client({ isAgent: true });
    expect(canSkipConsent(covering, client(), ['email'], [])).toBe(true);
    expect(canSkipConsent(covering, agent, ['email'], [])).toBe(false);
    expect(canSkipConsent(covering, agent, [], [])).toBe(false);
    expect(canSkipConsent(covering, client(), ['email'], [A])).toBe(true);
    expect(canSkipConsent(covering, agent, ['email'], [A])).toBe(false);
  });

  // draft-ietf-oauth-v2-1@17 §7.3.1: a request is processed as if nothing was
  // approved before, unless the client's identity can be assured.
  it.each([
    'http://127.0.0.1:49152/callback',
    'http://localhost:49152/callback',
    'http://[::1]:49152/callback',
    'https://localhost:8443/callback',
    'com.example.notes:/callback',
  ])(
    'never skips the screen for a public client whose code goes to %s',
    (redirectUri) => {
      const covering = consent({
        scopes: ['email'],
        resourceScopes: { [A]: ['email'] },
      });
      const native = client({ tokenEndpointAuthMethod: 'none' });
      expect(
        canSkipConsentAt(covering, native, ['email'], [], redirectUri)
      ).toBe(false);
      expect(canSkipConsentAt(covering, native, [], [], redirectUri)).toBe(
        false
      );
      expect(
        canSkipConsentAt(covering, native, ['email'], [A], redirectUri)
      ).toBe(false);
      // A client that authenticates when it redeems the code is another matter.
      expect(
        canSkipConsentAt(covering, client(), ['email'], [], redirectUri)
      ).toBe(true);
    }
  );

  it('skips it for a public client whose code goes to a web host over https', () => {
    const covering = consent({ scopes: ['email'] });
    expect(
      canSkipConsent(
        covering,
        client({ tokenEndpointAuthMethod: 'none' }),
        ['email'],
        []
      )
    ).toBe(true);
  });

  // #656, draft-ietf-oauth-v2-1@17 §7.3.1: the CLI client scripts sign in
  // through is public, on a loopback redirect any local program can name, so
  // a remembered decision never gives one a management token unasked.
  it('never skips the screen for a client listed for the management API, even under a covering consent', () => {
    const DEVELOPER = 'urn:qauth:aud:developer:v1-rc.1';
    const scopes = ['openid', 'qauth:developer:read', 'qauth:developer:write'];
    const covering = consent({
      scopes,
      resourceScopes: { [DEVELOPER]: scopes },
    });
    const cli = client({ scopes, tokenEndpointAuthMethod: 'none' });
    expect(canSkipConsent(covering, cli, scopes, [DEVELOPER])).toBe(true);
    expect(
      canSkipConsent(covering, { ...cli, managementApiAccess: false }, scopes, [
        DEVELOPER,
      ])
    ).toBe(true);
    expect(
      canSkipConsent(covering, { ...cli, managementApiAccess: true }, scopes, [
        DEVELOPER,
      ])
    ).toBe(false);
    expect(
      canSkipConsent(covering, { ...cli, managementApiAccess: true }, [], [])
    ).toBe(false);
  });
});

// ADR-017 Decision 9 (#633): the administrative consent of an operator-flagged
// first-party client.
describe('administrativeConsentFor', () => {
  it('covers a web_redirect client asking for no dangerous scope, with its profile as the basis', () => {
    expect(
      administrativeConsentFor(webRedirect(), ['read:foo', 'email'])
    ).toEqual({
      basis: 'web_redirect',
      scopes: ['read:foo', 'email'],
    });
  });

  it('covers a native_backend client whose policy parses', () => {
    expect(administrativeConsentFor(nativeBackend(), ['email'])).toEqual({
      basis: 'native_backend',
      scopes: ['email'],
    });
  });

  it('covers an empty scope set: the request asks for nothing to consent to', () => {
    expect(administrativeConsentFor(webRedirect(), [])).toEqual({
      basis: 'web_redirect',
      scopes: [],
    });
  });

  it('never covers a request with a dangerous scope, which shows the screen', () => {
    expect(
      administrativeConsentFor(webRedirect(), ['read:foo', 'write:foo'])
    ).toBeNull();
    expect(
      administrativeConsentFor(webRedirect({ scopes: ['agent:exec'] }), [
        'agent:exec',
      ])
    ).toBeNull();
    expect(
      administrativeConsentFor(nativeBackend(), ['email', 'write:foo'])
    ).toBeNull();
  });

  // The maintainer's decision on #959: the waiver never covers an admin sign-in.
  it('never covers a reserved admin scope (#959), for either profile', () => {
    const admin = {
      scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
    };
    expect(
      administrativeConsentFor(webRedirect(admin), [
        'openid',
        'qauth:admin:read',
      ])
    ).toBeNull();
    expect(
      administrativeConsentFor(webRedirect(admin), ['qauth:admin:security'])
    ).toBeNull();
    expect(
      administrativeConsentFor(nativeBackend(admin), [
        'openid',
        'qauth:admin:security',
      ])
    ).toBeNull();
    // The rest of the client's list is still waived.
    expect(administrativeConsentFor(webRedirect(admin), ['openid'])).toEqual({
      basis: 'web_redirect',
      scopes: ['openid'],
    });
  });

  it("never covers a registered resource's scope the client's own list does not hold (#1087)", () => {
    expect(
      administrativeConsentFor(
        webRedirect(),
        ['email', 'files:read'],
        ['files:read']
      )
    ).toBeNull();
    expect(
      administrativeConsentFor(webRedirect(), ['email'], ['files:read'])
    ).toEqual({
      basis: 'web_redirect',
      scopes: ['email'],
    });
  });

  it('is null for a client without a profile: nothing else widens the waiver', () => {
    expect(administrativeConsentFor(client(), ['email'])).toBeNull();
    expect(
      administrativeConsentFor(
        client({ tokenEndpointAuthMethod: 'private_key_jwt' }),
        ['email']
      )
    ).toBeNull();
  });

  it('is null when the profile does not resolve (fail-closed resolver)', () => {
    // Each row breaks one rule the database CHECKs hold, or carries a policy
    // that does not parse: the resolver reads it as no profile.
    for (const row of [
      webRedirect({ tokenEndpointAuthMethod: 'client_secret_basic' }),
      webRedirect({ developerId: '00000000-0000-4000-8000-000000000001' }),
      webRedirect({ isAgent: true }),
      webRedirect({ dynamicRegisteredAt: Date.now() }),
      webRedirect({ metadata: { registrationType: 'cimd' } }),
      webRedirect({ firstPartyPolicy: { flows: ['login'] } }),
      webRedirect({ firstPartyProfile: 'native_attested' }),
      nativeBackend({ firstPartyPolicy: null }),
      nativeBackend({ firstPartyPolicy: { flows: ['login'], unknown: true } }),
      nativeBackend({ grantTypes: ['refresh_token'] }),
    ]) {
      expect(administrativeConsentFor(row, ['email'])).toBeNull();
    }
  });
});

describe('administrativeConsentScopes', () => {
  it("is a first-party client's requested scopes minus the dangerous ones", () => {
    expect(
      administrativeConsentScopes(webRedirect(), [
        'read:foo',
        'write:foo',
        'email',
      ])
    ).toEqual(['read:foo', 'email']);
    expect(administrativeConsentScopes(nativeBackend(), ['write:foo'])).toEqual(
      []
    );
  });

  it('leaves every reserved admin scope out (#959)', () => {
    expect(
      administrativeConsentScopes(webRedirect(), [
        'openid',
        'qauth:admin:read',
        'qauth:admin:security',
      ])
    ).toEqual(['openid']);
  });

  it('is empty for a client whose profile does not resolve', () => {
    expect(
      administrativeConsentScopes(client(), ['read:foo', 'email'])
    ).toEqual([]);
    expect(
      administrativeConsentScopes(webRedirect({ developerId: 'someone' }), [
        'read:foo',
      ])
    ).toEqual([]);
  });
});

// #958: whether a refresh family may start, or keep refreshing, on an
// administrative consent.
describe('administrativeConsentStands', () => {
  it('stands for a first-party client and scopes none of which is dangerous', () => {
    expect(
      administrativeConsentStands(webRedirect(), ['read:foo', 'email'])
    ).toBe(true);
    expect(administrativeConsentStands(nativeBackend(), ['email'])).toBe(true);
    expect(administrativeConsentStands(webRedirect(), [])).toBe(true);
  });

  it('never stands for a dangerous scope, which only a stored consent gives a family', () => {
    expect(
      administrativeConsentStands(webRedirect(), ['read:foo', 'write:foo'])
    ).toBe(false);
    expect(administrativeConsentStands(webRedirect(), ['agent:exec'])).toBe(
      false
    );
  });

  it("never stands for a reserved admin scope (#959), while the API families' scopes do", () => {
    expect(
      administrativeConsentStands(webRedirect(), ['qauth:admin:security'])
    ).toBe(false);
    expect(
      administrativeConsentStands(webRedirect(), ['email', 'qauth:admin:read'])
    ).toBe(false);
    expect(
      administrativeConsentStands(webRedirect(), ['qauth:admin:unknown'])
    ).toBe(false);
    expect(
      administrativeConsentStands(webRedirect(), [
        'qauth:developer:read',
        'qauth:account:read',
      ])
    ).toBe(true);
  });

  it('does not stand once the profile is removed or no longer resolves', () => {
    expect(administrativeConsentStands(client(), ['email'])).toBe(false);
    expect(
      administrativeConsentStands(webRedirect({ firstPartyProfile: null }), [
        'email',
      ])
    ).toBe(false);
    expect(
      administrativeConsentStands(webRedirect({ developerId: 'someone' }), [
        'email',
      ])
    ).toBe(false);
    expect(
      administrativeConsentStands(
        nativeBackend({ firstPartyPolicy: { flows: [] } }),
        ['email']
      )
    ).toBe(false);
  });

  it('never stands for an agent client', () => {
    expect(
      administrativeConsentStands(webRedirect({ isAgent: true }), ['email'])
    ).toBe(false);
  });
});

describe('forcesLoginPrompt', () => {
  it('holds for a native_backend client only', () => {
    expect(forcesLoginPrompt(nativeBackend())).toBe(true);
    expect(forcesLoginPrompt(webRedirect())).toBe(false);
    expect(forcesLoginPrompt(client())).toBe(false);
  });

  it('does not hold for a native_backend row the resolver refuses', () => {
    expect(
      forcesLoginPrompt(nativeBackend({ tokenEndpointAuthMethod: 'none' }))
    ).toBe(false);
    expect(
      forcesLoginPrompt(nativeBackend({ firstPartyPolicy: { flows: [] } }))
    ).toBe(false);
  });
});

describe('canSkipConsent with an administrative consent (ADR-017 Decision 9)', () => {
  it('skips the screen for a first-party client with no stored consent', () => {
    expect(
      canSkipConsent(undefined, webRedirect(), ['read:foo', 'email'], [])
    ).toBe(true);
    expect(canSkipConsent(undefined, nativeBackend(), ['email'], [])).toBe(
      true
    );
  });

  it('skips it whatever the stored consent says, revoked or narrower', () => {
    const revoked = consent({
      scopes: ['email'],
      revokedAt: Date.now() - 1000,
    });
    expect(
      canSkipConsent(revoked, webRedirect(), ['read:foo', 'email'], [])
    ).toBe(true);
  });

  it('covers the resources of the request without a stored grant for them', () => {
    expect(
      canSkipConsent(
        undefined,
        webRedirect(),
        ['email'],
        ['https://rs.example/']
      )
    ).toBe(true);
  });

  it('does not skip a dangerous scope without a stored consent', () => {
    expect(
      canSkipConsent(undefined, webRedirect(), ['read:foo', 'write:foo'], [])
    ).toBe(false);
  });

  // A caller that asks only this question, not `evaluateStepUp`, must still
  // show a first-party client's dangerous scope, however it was granted before.
  it('does not skip a dangerous scope under a stored consent that covers it', () => {
    const covering = consent({
      scopes: ['read:foo', 'write:foo'],
      resourceScopes: { 'https://rs.example/': ['read:foo', 'write:foo'] },
    });
    expect(
      canSkipConsent(covering, webRedirect(), ['read:foo', 'write:foo'], [])
    ).toBe(false);
    expect(canSkipConsent(covering, nativeBackend(), ['write:foo'], [])).toBe(
      false
    );
    expect(
      canSkipConsent(
        covering,
        webRedirect(),
        ['write:foo'],
        ['https://rs.example/']
      )
    ).toBe(false);
    // The same stored consent still skips it for a client without a profile.
    expect(
      canSkipConsent(covering, client(), ['read:foo', 'write:foo'], [])
    ).toBe(true);
  });

  it('never skips a reserved admin scope, with or without a stored consent that covers it (#959)', () => {
    const admin = {
      scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
    };
    const covering = consent({
      scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
    });
    for (const scopes of [
      ['openid', 'qauth:admin:read'],
      ['qauth:admin:security'],
    ]) {
      expect(canSkipConsent(undefined, webRedirect(admin), scopes, [])).toBe(
        false
      );
      expect(canSkipConsent(covering, webRedirect(admin), scopes, [])).toBe(
        false
      );
      expect(canSkipConsent(covering, nativeBackend(admin), scopes, [])).toBe(
        false
      );
    }
  });

  it("leaves a registered resource's scope the client's list does not hold to a stored consent (#1087)", () => {
    const rs = 'https://rs.example/';
    expect(
      canSkipConsent(
        undefined,
        webRedirect(),
        ['files:read'],
        [rs],
        ['files:read']
      )
    ).toBe(false);
    const covering = consent({
      scopes: ['files:read'],
      resourceScopes: { [rs]: ['files:read'] },
    });
    expect(
      canSkipConsent(
        covering,
        webRedirect(),
        ['files:read'],
        [rs],
        ['files:read']
      )
    ).toBe(true);
  });

  it('leaves clients without a profile to the stored consent alone', () => {
    expect(canSkipConsent(undefined, client(), ['email'], [])).toBe(false);
    expect(
      canSkipConsent(
        undefined,
        client({ tokenEndpointAuthMethod: 'private_key_jwt' }),
        [],
        []
      )
    ).toBe(false);
    expect(
      canSkipConsent(consent({ scopes: ['email'] }), client(), ['email'], [])
    ).toBe(true);
  });
});

// #959, as `/oauth/authorize` combines the two helpers for a first-party
// client: the administrative consent set is its prior consent, so an admin
// scope is an elevation, shown on the screen and stepped up on a stale session.
describe('a first-party client asking for a reserved admin scope (#959)', () => {
  const NOW = 1_000_000_000_000;
  const admin = { scopes: ['openid', 'email', 'qauth:admin:security'] };

  function decide(
    client: OAuthClientLike,
    requested: string[],
    authTimeMs: number
  ) {
    return evaluateStepUp({
      requestedScopes: requested,
      priorConsentScopes: administrativeConsentScopes(client, requested),
      prompt: null,
      maxAgeSeconds: null,
      authTimeMs,
      nowMs: NOW,
      freshAuthWindowMs: 120_000,
    });
  }

  it('shows the screen and asks for a fresh sign-in on a stale session', () => {
    for (const row of [webRedirect(admin), nativeBackend(admin)]) {
      const d = decide(
        row,
        ['openid', 'qauth:admin:security'],
        NOW - 10 * 60 * 1000
      );
      expect(d.elevated).toEqual(['qauth:admin:security']);
      expect(d.requiresConsent).toBe(true);
      expect(d.requiresFreshLogin).toBe(true);
    }
  });

  it('still shows the screen right after a sign-in, which satisfies the step-up', () => {
    const d = decide(
      webRedirect(admin),
      ['openid', 'qauth:admin:security'],
      NOW - 30 * 1000
    );
    expect(d.requiresConsent).toBe(true);
    expect(d.requiresFreshLogin).toBe(false);
  });

  it('waives the rest of its list as before', () => {
    const d = decide(
      webRedirect(admin),
      ['openid', 'email'],
      NOW - 10 * 60 * 1000
    );
    expect(d.requiresConsent).toBe(false);
    expect(d.requiresFreshLogin).toBe(false);
  });
});

describe('describeDuration', () => {
  it('names a whole unit alone', () => {
    expect(describeDuration(1)).toBe('1 second');
    expect(describeDuration(60)).toBe('1 minute');
    expect(describeDuration(3600)).toBe('1 hour');
    expect(describeDuration(86_400)).toBe('1 day');
    expect(describeDuration(30 * 86_400)).toBe('30 days');
    expect(describeDuration(2 * 3600)).toBe('2 hours');
  });

  it('names every unit it holds, never rounding', () => {
    expect(describeDuration(90)).toBe('1 minute and 30 seconds');
    expect(describeDuration(90_000)).toBe('1 day and 1 hour');
    expect(describeDuration(90_061)).toBe(
      '1 day, 1 hour, 1 minute and 1 second'
    );
    expect(describeDuration(86_400 + 1)).toBe('1 day and 1 second');
    expect(describeDuration(7 * 86_400 + 12 * 3600)).toBe(
      '7 days and 12 hours'
    );
  });

  it('drops a fraction of a second', () => {
    expect(describeDuration(3600.9)).toBe('1 hour');
  });
});
