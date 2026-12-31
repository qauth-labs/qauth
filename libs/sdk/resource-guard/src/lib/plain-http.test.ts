import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import type { FetchLike, ResourceGuardConfig } from '../types';
import { ResourceGuard } from './core';
import { IntrospectionValidator } from './introspection-validator';
import { JwtValidator } from './jwt-validator';

/**
 * The addresses of the authorization server on plain `http` (#1857): the guard
 * and the two validators work with one, and warn about it once.
 */

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const RECEIVER = 'notes-mcp';
const CLIENT = { clientId: 'rs-introspect', clientSecret: 's3cr3t' };
const PLAIN_HTTP = 'http://auth.internal:3000';

/** The guard's options that hold an address, and how a config sets each to one on `origin`. */
const OPTIONS: ReadonlyArray<
  readonly [
    option: string,
    onOrigin: (origin: string) => Partial<ResourceGuardConfig>,
  ]
> = [
  ['authorizationServer', (origin) => ({ authorizationServer: origin })],
  ['jwksUri', (origin) => ({ jwksUri: `${origin}/keys` })],
  [
    'introspectionEndpoint',
    (origin) => ({ introspectionEndpoint: `${origin}/introspect` }),
  ],
  [
    'securityEvents.jwksUri',
    (origin) => ({
      securityEvents: { audience: RECEIVER, jwksUri: `${origin}/event-keys` },
    }),
  ],
];

/** Addresses that keep the rule. */
const UNWARNED = [
  'https://auth.example.org:8443',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  'http://[::1]:3000',
];

let privateKey: CryptoKey;
let publicJwk: JWK;

beforeAll(async () => {
  const pair = await generateKeyPair('EdDSA', { extractable: true });
  privateKey = pair.privateKey;
  publicJwk = {
    ...(await exportJWK(pair.publicKey)),
    alg: 'EdDSA',
    kid: 'k1',
    use: 'sig',
  };
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** An authorization server at every address: a `GET` reads its keys, a `POST` introspects. */
function authorizationServer() {
  const calls: string[] = [];
  const fetch: FetchLike = async (input, init) => {
    calls.push(String(input));
    const body =
      init?.method === 'POST'
        ? { active: true, sub: 'user-1', scope: 'mcp:read', aud: RESOURCE }
        : { keys: [publicJwk] };
    return {
      ok: true,
      status: 200,
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  return { fetch, calls };
}

function recordingLogger() {
  const warnings: string[] = [];
  return {
    warnings,
    logger: {
      warn: (message: string) => void warnings.push(message),
      error: () => undefined,
    },
  };
}

/** A guard that calls all four addresses, and what it logged while it was made. */
function guardWith(config: Partial<ResourceGuardConfig>) {
  const { warnings, logger } = recordingLogger();
  const { fetch, calls } = authorizationServer();
  const guard = new ResourceGuard({
    resource: RESOURCE,
    authorizationServer: ISSUER,
    validationMode: 'introspection',
    introspectionClient: CLIENT,
    securityEvents: { audience: RECEIVER },
    logger,
    fetch,
    ...config,
  });
  return { guard, warnings, calls };
}

function signed(
  typ: string,
  issuer: string,
  audience: string,
  claims: Record<string, unknown>
): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k1', typ })
    .setIssuedAt()
    .setIssuer(issuer)
    .setAudience(audience)
    .setExpirationTime('300s')
    .sign(privateKey);
}

const accessToken = (issuer = ISSUER) =>
  signed('at+jwt', issuer, RESOURCE, { sub: 'user-1', scope: 'mcp:read' });

describe('ResourceGuard — plain http to the authorization server (#1857)', () => {
  it.each(OPTIONS)(
    'warns once about plain http in %s, and works',
    async (option, onOrigin) => {
      const { guard, warnings, calls } = guardWith(onOrigin(PLAIN_HTTP));
      const issuer = guard.authorizationServer;

      await expect(
        guard.authenticate(`Bearer ${await accessToken(issuer)}`)
      ).resolves.toMatchObject({ sub: 'user-1' });
      await expect(
        guard.receiveSecurityEvent(
          await signed('secevent+jwt', issuer, RECEIVER, {
            jti: 'event-1',
            events: { 'https://example.com/event': {} },
          })
        )
      ).resolves.toBeDefined();

      expect(calls.some((url) => url.startsWith(PLAIN_HTTP))).toBe(true);
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain(`\`${option}\``);
    }
  );

  describe.each(OPTIONS)('%s', (_option, onOrigin) => {
    it.each(UNWARNED)('does not warn about %s', (origin) => {
      expect(guardWith(onOrigin(origin)).warnings).toEqual([]);
    });

    it('does not warn about plain http with dangerouslyAllowPlainHttp', () => {
      const { warnings } = guardWith({
        ...onOrigin(PLAIN_HTTP),
        dangerouslyAllowPlainHttp: true,
      });
      expect(warnings).toEqual([]);
    });
  });

  it('warns about each address on plain http, one warning for one address', () => {
    const { warnings } = guardWith({
      jwksUri: `${PLAIN_HTTP}/keys`,
      introspectionEndpoint: `${PLAIN_HTTP}/introspect`,
    });
    expect(warnings).toHaveLength(2);
    expect(warnings[0]).toContain('`jwksUri`');
    expect(warnings[1]).toContain('`introspectionEndpoint`');
  });

  it.each([
    'http://localhost.example.com',
    'http://127.0.0.1.example.com',
    'http://localhost@auth.internal',
  ])('takes %s for no loopback address', (origin) => {
    expect(guardWith({ jwksUri: `${origin}/keys` }).warnings).toHaveLength(1);
  });

  it.each([
    ['http://admin:hunter2@auth.internal:3000/introspect', 'plain http'],
    // ... and `admin:12` as this one's host and port.
    ['http://admin:12#hunter2@auth.internal/introspect', 'plain http'],
    // The URL parser reads `admin:` as this one's scheme.
    ['admin:hunter2@auth.internal/introspect', 'not an https URL'],
    ['//admin:hunter2@auth.internal/introspect', 'not an https URL'],
  ])(
    'never logs the user information of an address: %s',
    (introspectionEndpoint, says) => {
      const { warnings } = guardWith({ introspectionEndpoint });
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain('`introspectionEndpoint`');
      expect(warnings[0]).toContain(says);
      expect(warnings[0]).not.toMatch(/admin|hunter2|12/);
    }
  );

  it('still warns about an address that is not http with dangerouslyAllowPlainHttp', () => {
    const { warnings } = guardWith({
      introspectionEndpoint: 'ftp://auth.internal/introspect',
      dangerouslyAllowPlainHttp: true,
    });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('not an https URL');
  });

  it('takes a null of an untyped caller for an option left unset, as the guard does', () => {
    const { warnings } = guardWith({
      jwksUri: null,
      introspectionEndpoint: null,
      securityEvents: { audience: RECEIVER, jwksUri: null },
    } as unknown as Partial<ResourceGuardConfig>);
    expect(warnings).toEqual([]);
  });

  it('does not check resource, which the guard never calls', () => {
    expect(
      guardWith({ resource: 'http://mcp.internal:4000' }).warnings
    ).toEqual([]);
  });
});

describe('the validators used on their own — plain http (#1857)', () => {
  interface Made {
    readonly validate: (token: string) => Promise<{ sub?: string }>;
  }
  interface Options {
    readonly dangerouslyAllowPlainHttp?: boolean;
    readonly logger?: ReturnType<typeof recordingLogger>['logger'];
  }
  const VALIDATORS: Record<
    string,
    { option: string; make: (origin: string, options: Options) => Made }
  > = {
    JwtValidator: {
      option: 'jwksUri',
      make: (origin, options) =>
        new JwtValidator({
          jwksUri: `${origin}/keys`,
          issuer: ISSUER,
          audience: RESOURCE,
          fetch: authorizationServer().fetch,
          ...options,
        }),
    },
    IntrospectionValidator: {
      option: 'endpoint',
      make: (origin, options) =>
        new IntrospectionValidator({
          endpoint: `${origin}/introspect`,
          audience: RESOURCE,
          client: CLIENT,
          fetch: authorizationServer().fetch,
          ...options,
        }),
    },
  };

  describe.each(Object.entries(VALIDATORS))('%s', (_name, { option, make }) => {
    it('warns once about plain http, and works', async () => {
      const { warnings, logger } = recordingLogger();
      const validator = make(PLAIN_HTTP, { logger });
      await expect(
        validator.validate(await accessToken())
      ).resolves.toMatchObject({ sub: 'user-1' });

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain(`\`${option}\``);
    });

    it.each(UNWARNED)('does not warn about %s', (origin) => {
      const { warnings, logger } = recordingLogger();
      make(origin, { logger });
      expect(warnings).toEqual([]);
    });

    it('does not warn with dangerouslyAllowPlainHttp', () => {
      const { warnings, logger } = recordingLogger();
      make(PLAIN_HTTP, { logger, dangerouslyAllowPlainHttp: true });
      expect(warnings).toEqual([]);
    });

    it('warns on the console without a logger', () => {
      const warn = vi
        .spyOn(console, 'warn')
        .mockImplementation(() => undefined);
      make(PLAIN_HTTP, {});
      expect(warn).toHaveBeenCalledTimes(1);
      expect(warn.mock.calls[0]?.[0]).toContain(`\`${option}\``);
    });
  });
});
