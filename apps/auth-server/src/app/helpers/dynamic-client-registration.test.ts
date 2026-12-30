import {
  InvalidClientMetadataError,
  InvalidRedirectUriError,
} from '@qauth-labs/shared-errors';
import { describe, expect, it, vi } from 'vitest';

import {
  registrationSchemaError,
  validateAndNormalize,
  validateRedirectUri,
} from './dynamic-client-registration';

/** `REDIRECT_URI_CUSTOM_SCHEMES` unset: the default. */
const NO_CUSTOM_SCHEMES: readonly string[] = [];

describe('validateRedirectUri', () => {
  it('accepts https URIs', () => {
    expect(() =>
      validateRedirectUri('https://app.example/cb', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
  });

  it('accepts http only for loopback addresses', () => {
    expect(() =>
      validateRedirectUri('http://127.0.0.1:8080/cb', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
    expect(() =>
      validateRedirectUri('http://[::1]:8080/cb', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
    expect(() =>
      validateRedirectUri('http://localhost:9000/cb', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
  });

  it('accepts portless loopback redirects (RFC 8252 §7.3 — the port is chosen per request, #414)', () => {
    expect(() =>
      validateRedirectUri('http://127.0.0.1/callback', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
    expect(() =>
      validateRedirectUri('http://[::1]/callback', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
    expect(() =>
      validateRedirectUri('http://localhost/callback', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
  });

  it('rejects http for non-loopback hosts', () => {
    expect(() =>
      validateRedirectUri('http://app.example/cb', NO_CUSTOM_SCHEMES)
    ).toThrow(InvalidRedirectUriError);
  });

  it('accepts private-use schemes for native apps (RFC 8252 §7.1)', () => {
    expect(() =>
      validateRedirectUri('com.example.app:/oauth/callback', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
    expect(() =>
      validateRedirectUri('com.example.app://oauth/callback', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
    expect(() =>
      validateRedirectUri(
        'com.googleusercontent.apps.123-abc:/oauth2redirect',
        NO_CUSTOM_SCHEMES
      )
    ).not.toThrow();
  });

  // Found while fixing the findings of scan qauth-20261015-005: any
  // syntactically valid scheme used to pass.
  it.each([
    'javascript:alert(document.domain)',
    'JAVASCRIPT:alert(1)//',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'blob:https://app.example/0b3f5a2e-6c1d-4d7e-9a8b-1f2e3d4c5b6a',
    'about:blank',
    'myapp:/callback',
    'myapp://callback',
    'ftp://files.example/cb',
    'wss://app.example/cb',
    'com..example:/cb',
  ])('refuses the redirect URI %s (scheme not allowed)', (uri) => {
    expect(() => validateRedirectUri(uri, NO_CUSTOM_SCHEMES)).toThrow(
      InvalidRedirectUriError
    );
  });

  // ADR-019 Decision 6 (#593): the consent screen shows where the code goes,
  // so a URI it cannot describe is refused here, not after the user signed in.
  it.each([
    'https://my_app.example.com/cb',
    'https://a..b.example/cb',
    'https://-app.example.com/cb',
    'https://app-.example.com/cb',
    `https://${'a'.repeat(64)}.example/cb`,
    'https://[2001:db8::1]/cb',
    `com.example.${'a'.repeat(60)}:/cb`,
  ])(
    'refuses the redirect URI %s (the consent screen cannot show it)',
    (uri) => {
      expect(() => validateRedirectUri(uri, NO_CUSTOM_SCHEMES)).toThrow(
        expect.objectContaining({
          name: InvalidRedirectUriError.name,
          errorDescription: expect.stringContaining(
            'must name a DNS host of valid labels'
          ),
        })
      );
    }
  );

  it('accepts what the consent screen shows: a host, an IPv4 address, a loopback address, an app scheme', () => {
    for (const uri of [
      'https://xn--bcher-kva.example/cb',
      'https://192.0.2.10/cb',
      'http://[::1]/cb',
      `com.example.${'a'.repeat(52)}:/cb`,
    ]) {
      expect(
        () => validateRedirectUri(uri, NO_CUSTOM_SCHEMES),
        uri
      ).not.toThrow();
    }
  });

  describe('REDIRECT_URI_CUSTOM_SCHEMES (#774)', () => {
    const cursorCallback = 'cursor://anysphere.cursor-mcp/oauth/callback';

    it('refuses a bare scheme by default, with the existing error', () => {
      expect(() =>
        validateRedirectUri(cursorCallback, NO_CUSTOM_SCHEMES)
      ).toThrow(InvalidRedirectUriError);
    });

    it('accepts a bare scheme the deployment lists', () => {
      expect(() =>
        validateRedirectUri(cursorCallback, ['cursor'])
      ).not.toThrow();
    });

    it('still refuses a bare scheme that is not listed', () => {
      expect(() => validateRedirectUri('myapp://callback', ['cursor'])).toThrow(
        InvalidRedirectUriError
      );
    });

    it('still refuses a fragment on a listed scheme', () => {
      expect(() =>
        validateRedirectUri(`${cursorCallback}#x`, ['cursor'])
      ).toThrow(InvalidRedirectUriError);
    });

    it('refuses javascript: even when the list names it', () => {
      expect(() =>
        validateRedirectUri('javascript:alert(1)', ['javascript'])
      ).toThrow(InvalidRedirectUriError);
    });

    it('carries the list through dynamic registration', () => {
      const body = { redirect_uris: [cursorCallback] };
      expect(() =>
        validateAndNormalize(body, ['openid'], NO_CUSTOM_SCHEMES)
      ).toThrow(InvalidRedirectUriError);
      expect(
        validateAndNormalize(body, ['openid'], ['cursor']).redirectUris
      ).toEqual([cursorCallback]);
    });
  });

  it('rejects redirect URIs containing a fragment', () => {
    expect(() =>
      validateRedirectUri('https://app.example/cb#fragment', NO_CUSTOM_SCHEMES)
    ).toThrow(InvalidRedirectUriError);
  });

  // OAuth 2.1 §2.3 (draft-ietf-oauth-v2-1@17, #929).
  it.each([
    ['code', 'https://app.example/cb?code=1'],
    ['state', 'https://app.example/cb?state=a'],
    ['iss', 'https://app.example/cb?iss=x'],
    ['error', 'https://app.example/cb?error=e'],
    ['error_description', 'https://app.example/cb?tab=1&error_description=d'],
    [
      'error_uri',
      'https://app.example/cb?error_uri=https%3A%2F%2Fapp.example%2Fhelp',
    ],
    ['code', 'http://127.0.0.1:8080/cb?code'],
    ['state', 'com.example.app:/cb?state=a'],
  ])(
    'refuses a redirect URI whose query carries the authorization response parameter %s: %s',
    (name, uri) => {
      expect(() => validateRedirectUri(uri, NO_CUSTOM_SCHEMES)).toThrow(
        expect.objectContaining({
          name: InvalidRedirectUriError.name,
          errorDescription: `redirect_uri must not carry the authorization response parameter "${name}" in its query`,
        })
      );
    }
  );

  it('accepts a redirect URI whose query carries other parameters', () => {
    for (const uri of [
      'https://app.example/cb?tab=1',
      'https://app.example/cb?next=%2Fhome&CODE=1',
      'http://127.0.0.1:8080/cb?session=1',
    ]) {
      expect(
        () => validateRedirectUri(uri, NO_CUSTOM_SCHEMES),
        uri
      ).not.toThrow();
    }
  });

  it('rejects malformed URIs', () => {
    expect(() => validateRedirectUri('not a url', NO_CUSTOM_SCHEMES)).toThrow(
      InvalidRedirectUriError
    );
  });

  it('rejects a tab or line break anywhere in the URI, which new URL() would silently delete', () => {
    for (const uri of [
      'https://app.example/c\tb',
      'https://app.exa\nmple/cb',
      'https://app.example/cb\r\n',
      '\thttps://app.example/cb',
    ]) {
      expect(() => validateRedirectUri(uri, NO_CUSTOM_SCHEMES)).toThrow(
        InvalidRedirectUriError
      );
    }
  });

  it('refuses a URI that is not printable ASCII BEFORE parsing it', () => {
    // `new URL()` is quadratic in the distinct non-ASCII characters of a host:
    // twenty 2048-character CJK hosts held the event loop for ~0.36 s per
    // anonymous registration. RFC 3986 URIs are ASCII; an IDN host is written
    // in its `xn--` form.
    const cjkHost = Array.from({ length: 1000 }, (_, i) =>
      String.fromCodePoint(0x4e00 + i)
    ).join('');
    const URLConstructor = globalThis.URL;
    const constructed = vi.fn();
    vi.stubGlobal(
      'URL',
      class extends URLConstructor {
        constructor(...args: ConstructorParameters<typeof URL>) {
          constructed();
          super(...args);
        }
      }
    );
    try {
      for (const uri of [
        `https://${cjkHost}/cb`,
        'https://bücher.example/cb',
        'https://a.example/c b',
      ]) {
        expect(() => validateRedirectUri(uri, NO_CUSTOM_SCHEMES)).toThrow(
          InvalidRedirectUriError
        );
      }
      expect(constructed).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
    expect(() =>
      validateRedirectUri('https://xn--bcher-kva.example/cb', NO_CUSTOM_SCHEMES)
    ).not.toThrow();
  });
});

describe('validateAndNormalize', () => {
  const allowedScopes = ['openid', 'profile', 'email', 'offline_access'];

  it('refuses the whole request for one redirect URI whose query carries a response parameter (#929)', () => {
    expect(() =>
      validateAndNormalize(
        {
          redirect_uris: [
            'https://app.example/cb?tab=1',
            'https://app.example/cb?state=a',
          ],
        },
        allowedScopes,
        NO_CUSTOM_SCHEMES
      )
    ).toThrow(InvalidRedirectUriError);
    expect(
      validateAndNormalize(
        { redirect_uris: ['https://app.example/cb?tab=1'] },
        allowedScopes,
        NO_CUSTOM_SCHEMES
      ).redirectUris
    ).toEqual(['https://app.example/cb?tab=1']);
  });

  it('defaults grant_types/response_types/token_endpoint_auth_method when omitted', () => {
    const n = validateAndNormalize(
      { redirect_uris: ['https://app.example/cb'] },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.grantTypes).toEqual(['authorization_code', 'refresh_token']);
    expect(n.responseTypes).toEqual(['code']);
    expect(n.tokenEndpointAuthMethod).toBe('none');
    expect(n.isPublic).toBe(true);
  });

  it('registers a portless loopback redirect verbatim (#414)', () => {
    const uris = [
      'http://127.0.0.1/callback',
      'http://[::1]/callback',
      'http://localhost/callback',
    ];
    const n = validateAndNormalize(
      { redirect_uris: uris },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.redirectUris).toEqual(uris);
  });

  it('caps requested scopes to the realm allowlist', () => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: 'openid email',
      },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual(['openid', 'email']);
    expect(n.scopeString).toBe('openid email');
  });

  it('caps out scopes outside the realm allowlist instead of rejecting (RFC 7591 §2)', () => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: 'openid example:admin',
      },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual(['openid']);
    expect(n.scopeString).toBe('openid');
  });

  it('de-dupes requested scopes while capping', () => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: 'openid openid email example:admin',
      },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual(['openid', 'email']);
  });

  it('drops all scopes when the realm allowlist is empty', () => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: 'openid',
      },
      [],
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual([]);
    expect(n.scopeString).toBeUndefined();
  });

  // #507: a scope in QAuth's `qauth:` namespace is dropped like any scope
  // outside the allowlist; the registration goes through with the rest.
  it.each([
    'qauth:admin:read',
    'qauth:admin:write',
    'qauth:admin:security',
    'qauth:anything',
    'QAuth:Admin:Security',
  ])('drops %s and registers the rest', (reserved) => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: `openid ${reserved} profile`,
      },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual(['openid', 'profile']);
  });

  it('drops a qauth: scope even when the list it is checked against holds one', () => {
    // The realm allowlist cannot hold one (CHECK and repository), but the list
    // may come from elsewhere: the namespace is left out regardless.
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: 'openid qauth:admin:read',
      },
      [...allowedScopes, 'qauth:admin:read'],
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual(['openid']);
    expect(n.scopeString).toBe('openid');
  });

  it("treats other servers' admin: scopes as ordinary scopes, kept when the allowlist lists them", () => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        scope: 'openid admin:org admin:read example:qauth',
      },
      [...allowedScopes, 'admin:org'],
      NO_CUSTOM_SCHEMES
    );
    expect(n.scopes).toEqual(['openid', 'admin:org']);
  });

  it('requires redirect_uris for authorization_code grants', () => {
    expect(() =>
      validateAndNormalize(
        { grant_types: ['authorization_code'], response_types: ['code'] },
        allowedScopes,
        NO_CUSTOM_SCHEMES
      )
    ).toThrow(InvalidRedirectUriError);
  });

  it('allows client_credentials without redirect_uris', () => {
    const n = validateAndNormalize(
      {
        grant_types: ['client_credentials'],
        response_types: [],
        token_endpoint_auth_method: 'client_secret_basic',
      },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.redirectUris).toEqual([]);
    expect(n.isPublic).toBe(false);
  });

  it('rejects client_credentials with token_endpoint_auth_method=none', () => {
    expect(() =>
      validateAndNormalize(
        {
          grant_types: ['client_credentials'],
          response_types: [],
          token_endpoint_auth_method: 'none',
        },
        allowedScopes,
        NO_CUSTOM_SCHEMES
      )
    ).toThrow(InvalidClientMetadataError);
  });

  it('rejects authorization_code grant without code response_type', () => {
    expect(() =>
      validateAndNormalize(
        {
          redirect_uris: ['https://app.example/cb'],
          grant_types: ['authorization_code'],
          response_types: [],
        },
        allowedScopes,
        NO_CUSTOM_SCHEMES
      )
    ).toThrow(InvalidClientMetadataError);
  });

  it('marks confidential clients as non-public', () => {
    const n = validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        token_endpoint_auth_method: 'client_secret_basic',
      },
      allowedScopes,
      NO_CUSTOM_SCHEMES
    );
    expect(n.isPublic).toBe(false);
    expect(n.tokenEndpointAuthMethod).toBe('client_secret_basic');
  });
});

describe('post_logout_redirect_uris (OpenID Connect RP-Initiated Logout 1.0 §3.1, #675)', () => {
  const allowedScopes = ['openid'];
  const register = (
    postLogoutRedirectUris?: string[],
    customSchemes = NO_CUSTOM_SCHEMES
  ) =>
    validateAndNormalize(
      {
        redirect_uris: ['https://app.example/cb'],
        ...(postLogoutRedirectUris === undefined
          ? {}
          : { post_logout_redirect_uris: postLogoutRedirectUris }),
      },
      allowedScopes,
      customSchemes
    );

  it('registers none when the request names none', () => {
    expect(register().postLogoutRedirectUris).toEqual([]);
  });

  it('registers the URIs a redirect URI may be, verbatim', () => {
    const uris = [
      'https://app.example/bye',
      'http://127.0.0.1/bye',
      'com.example.app:/bye',
    ];
    expect(register(uris).postLogoutRedirectUris).toEqual(uris);
  });

  it("registers a URI whose query carries an authorization response parameter: that rule (#929) is the redirect URI's", () => {
    expect(
      register(['https://app.example/bye?state=a']).postLogoutRedirectUris
    ).toEqual(['https://app.example/bye?state=a']);
  });

  it('carries the deployment custom schemes through (#774)', () => {
    expect(register(['myapp:/bye'], ['myapp']).postLogoutRedirectUris).toEqual([
      'myapp:/bye',
    ]);
    expect(() => register(['myapp:/bye'])).toThrow(InvalidClientMetadataError);
  });

  it.each([
    ['plain http to a non-loopback host', 'http://app.example/bye'],
    ['a fragment', 'https://app.example/bye#x'],
    ['a URI the consent screen cannot show', 'https://app_x.example/bye'],
    ['javascript:', 'javascript:alert(1)'],
    ['a relative reference', '/bye'],
    ['a line break', 'https://app.example/b\nye'],
  ])(
    'refuses %s as invalid_client_metadata naming the field',
    (_label, uri) => {
      let caught: unknown;
      try {
        register(['https://app.example/bye', uri]);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(InvalidClientMetadataError);
      expect((caught as InvalidClientMetadataError).errorDescription).toMatch(
        /^post_logout_redirect_uris: /
      );
    }
  );
});

describe('registrationSchemaError and post_logout_redirect_uris (#675)', () => {
  it('answers invalid_client_metadata for a schema refusal under post_logout_redirect_uris', () => {
    expect(
      registrationSchemaError([
        { instancePath: '/post_logout_redirect_uris/0', message: 'Too big' },
      ])
    ).toBeInstanceOf(InvalidClientMetadataError);
  });
});
