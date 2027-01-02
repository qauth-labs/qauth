import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';

import rateLimit from '@fastify/rate-limit';
import { defined } from '@qauth-labs/shared-testing/defined';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';

import { clientAddressKey, UNKNOWN_CLIENT_ADDRESS } from './client-address';

const key = (ip?: string, remoteAddress?: string) =>
  clientAddressKey({
    ip,
    socket: remoteAddress === undefined ? undefined : { remoteAddress },
  });

describe('clientAddressKey', () => {
  it('keeps an IPv4 address unchanged', () => {
    expect(key('203.0.113.7')).toBe('203.0.113.7');
    expect(key('127.0.0.1')).toBe('127.0.0.1');
  });

  it('gives two IPv6 addresses in the same /64 the same key', () => {
    const a = key('2001:db8:1:2:aaaa:bbbb:cccc:dddd');
    const b = key('2001:db8:1:2::1');
    expect(a).toBe(b);
    expect(a).toBe('2001:db8:1:2::');
  });

  it('gives IPv6 addresses in different /64s different keys', () => {
    expect(key('2001:db8:1:2::1')).not.toBe(key('2001:db8:1:3::1'));
    expect(key('2001:db8:1:2::1')).not.toBe(key('2001:db9:1:2::1'));
  });

  it('keys an IPv4-mapped IPv6 address as its IPv4 form', () => {
    expect(key('::ffff:203.0.113.7')).toBe(key('203.0.113.7'));
    expect(key('::FFFF:203.0.113.7')).toBe('203.0.113.7');
    expect(key('0:0:0:0:0:ffff:cb00:7107')).toBe('203.0.113.7');
  });

  it('gives every textual form of one IPv6 address one key', () => {
    const forms = [
      '2001:db8:1:2::ff',
      '2001:DB8:1:2::FF',
      '2001:0db8:0001:0002:0000:0000:0000:00ff',
      '2001:db8:1:2:0:0:0:ff',
      '2001:db8:1:2::ff%eth0',
    ];
    expect(new Set(forms.map((form) => key(form)))).toEqual(
      new Set(['2001:db8:1:2::'])
    );
  });

  it('falls back to the socket peer when request.ip is empty', () => {
    expect(key(undefined, '198.51.100.4')).toBe('198.51.100.4');
    expect(key('', '2001:db8:1:2::9')).toBe('2001:db8:1:2::');
  });

  it('returns the fallback key when no address is known', () => {
    expect(key()).toBe(UNKNOWN_CLIENT_ADDRESS);
    expect(key('')).toBe(UNKNOWN_CLIENT_ADDRESS);
    expect(clientAddressKey({})).toBe('unknown');
    expect(key(undefined, '')).toBe(UNKNOWN_CLIENT_ADDRESS);
  });

  it('keys an address in the 64:ff9b::/96 translation prefix per address', () => {
    expect(key('64:ff9b::203.0.113.7')).not.toBe(key('64:ff9b::198.51.100.4'));
    expect(key('64:ff9b::203.0.113.7')).toBe(key('64:ff9b::cb00:7107'));
    expect(key('64:ff9b:1::1')).toBe(key('64:ff9b:1::2'));
  });

  it('keys a value that is not an IP address as itself', () => {
    expect(key('Not-An-Address')).toBe('not-an-address');
  });
});

describe('clientAddressKey as a @fastify/rate-limit keyGenerator', () => {
  async function limitedApp() {
    const app = Fastify();
    await app.register(rateLimit, {
      max: 1,
      timeWindow: 60_000,
      keyGenerator: clientAddressKey,
    });
    app.get('/', async () => 'ok');
    await app.ready();
    return app;
  }

  it('shares one bucket across a /64 and keeps other clients apart', async () => {
    const app = await limitedApp();
    const status = async (remoteAddress: string) =>
      (await app.inject({ method: 'GET', url: '/', remoteAddress })).statusCode;
    try {
      expect(await status('2001:db8:1:2::1')).toBe(200);
      expect(await status('2001:db8:1:2:ffff:eeee:dddd:cccc')).toBe(429);
      expect(await status('2001:db8:1:3::1')).toBe(200);
      expect(await status('203.0.113.7')).toBe(200);
      expect(await status('::ffff:203.0.113.7')).toBe(429);
    } finally {
      await app.close();
    }
  });
});

/**
 * The auth-server's `src/app` directory. Walks up from the cwd, so the lookup works
 * from the project directory or the workspace root.
 */
function resolveAppDir(): string {
  let dir = process.cwd();
  for (let depth = 0; depth < 8; depth += 1) {
    for (const candidate of [
      join(dir, 'src', 'app'),
      join(dir, 'apps', 'auth-server', 'src', 'app'),
    ]) {
      if (existsSync(join(candidate, 'helpers', 'client-address.ts')))
        return candidate;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error(
    'Could not locate apps/auth-server/src/app from cwd ' + process.cwd()
  );
}

describe('rate-limit key functions in the app', () => {
  // Every limit keys by realm and address (`realmRateLimitKey`, #487), which
  // derives the address part from clientAddressKey. The admin listener (#511,
  // `admin/`) has no host realm: its ceilings key by address alone and by the
  // token's subject, each with a key function of its own, which reads admin
  // claims a public route's request does not carry. The Interaction API
  // (#616, ADR-019 Decision 6) keys a step read from one of the ceremony app
  // server's listed addresses (`CEREMONY_APP_PEERS`, #982) by realm and
  // interaction, because that server makes the read for every browser, and
  // every other step read by realm and address through realmRateLimitKey; it
  // keys its answers and all its posts by realm and address with a bucket suffix. Each has a
  // named key function in that route file. Token introspection (#750) keys
  // an authenticated client's budget by realm and client, and the refused
  // requests, the self-registered clients' secret checks and the requests
  // over a budget by realm and address, each under a prefix of its own; the
  // key functions live in helpers/introspection-budget.ts. A
  // first-party backend listed in FIRST_PARTY_BACKEND_PEERS (#646, ADR-017
  // Decision 7) counts by realm and its exact address under a prefix of its
  // own, at the routes that wrap their rateLimit in
  // withFirstPartyBackendPeerCap; every other request there keeps the
  // route's own key, realmRateLimitKey at each call site.
  const PUBLIC_KEY_FUNCTIONS = new Set(['realmRateLimitKey']);
  // The refused calls that present a DPoP token (#1867) have a bucket of their
  // own per address, and so has each admin of the token inspector (#607).
  const ADMIN_KEY_FUNCTIONS = new Set([
    'adminAddressRateLimitKey',
    'adminAddressTokenRefusalRateLimitKey',
    'adminSubjectRateLimitKey',
    'adminTokenInspectRateLimitKey',
  ]);
  const INTERACTION_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'interactionReadRateLimitKey',
    'interactionAnswerRateLimitKey',
    'interactionPostRateLimitKey',
    'interactionForeignPostRateLimitKey',
  ]);
  const INTROSPECTION_KEY_FUNCTIONS = new Set([
    'introspectionClientRateLimitKey',
    'introspectionRefusalRateLimitKey',
    'introspectionSelfRegisteredRateLimitKey',
    'introspectionOverBudgetRateLimitKey',
  ]);
  const FIRST_PARTY_PEER_KEY_FUNCTIONS = new Set([
    'firstPartyBackendPeerAwareKey',
  ]);
  // The token and revocation endpoints count what proves no client by realm and
  // address, under a prefix of their own.
  const UNAUTHENTICATED_KEY_FUNCTIONS = new Set([
    'unauthenticatedRateLimitKey',
  ]);
  // The account API counts a sign-in, or by realm and address what proves none.
  const ACCOUNT_KEY_FUNCTIONS = new Set(['accountCallerRateLimitKey']);
  // The device authorization endpoint (#659) also counts each authenticated
  // client, whatever address it calls from.
  const DEVICE_AUTHORIZATION_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'deviceAuthorizationClientRateLimitKey',
  ]);
  // The callbacks of the upstream providers count those of a sign-in the browser
  // started apart from the others, and a form post for each sign-in.
  const UPSTREAM_KEY_FUNCTIONS = new Set([
    'callbackRateLimitKey',
    'formPostRateLimitKey',
    'upstreamPostRateLimitKey',
  ]);
  // The CIMD validator (#604) also counts each signed-in developer, whatever
  // address they call from.
  const CIMD_VALIDATE_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'cimdValidateDeveloperRateLimitKey',
  ]);
  // The token inspector (#607) counts each signed-in developer the same way.
  const TOKEN_INSPECT_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'inspectDeveloperRateLimitKey',
  ]);

  // The poll endpoint of an SSF stream counts each address by the shared
  // function, and each receiver, known from its token, by its realm and client
  // (#1659).
  const SSF_POLL_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'ssfPollReceiverKey',
  ]);

  /**
   * The account API's agent routes (#1664): the count by address, and a second
   * one by the person the accepted token names.
   */
  const AGENT_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'agentPersonRateLimitKey',
  ]);

  // A node of an Authority Tree (#1712) is counted by address, and once it has shown
  // which one it is by its client and its tree.
  const NODE_KEY_FUNCTIONS = new Set([
    'realmRateLimitKey',
    'clientAndTreeRateLimitKey',
  ]);

  // The credential service (#1716) counts by the same two, and fails closed.
  const CREDENTIAL_KEY_FUNCTIONS = new Set([
    'credentialAddressRateLimitKey',
    'credentialHolderRateLimitKey',
  ]);

  it('derive every key from realmRateLimitKey, or on the admin listener from its own key functions', () => {
    const appDir = resolveAppDir();
    const files = readdirSync(appDir, {
      recursive: true,
      encoding: 'utf8',
    }).filter((file) => file.endsWith('.ts') && !file.endsWith('.test.ts'));
    const offenders: string[] = [];
    let keyGenerators = 0;
    for (const file of files) {
      const source = readFileSync(join(appDir, file), 'utf8');
      const allowed = file.startsWith(`admin${sep}`)
        ? ADMIN_KEY_FUNCTIONS
        : file === join('routes', 'interaction-api.ts')
          ? INTERACTION_KEY_FUNCTIONS
          : file === join('routes', 'oauth', 'introspect.ts')
            ? INTROSPECTION_KEY_FUNCTIONS
            : file === join('helpers', 'first-party-peer-rate-limit.ts')
              ? FIRST_PARTY_PEER_KEY_FUNCTIONS
              : file === join('routes', 'oauth', 'device-authorization.ts')
                ? DEVICE_AUTHORIZATION_KEY_FUNCTIONS
                : file === join('routes', 'developer', 'cimd.ts')
                  ? CIMD_VALIDATE_KEY_FUNCTIONS
                  : file === join('routes', 'developer', 'search.ts')
                    ? TOKEN_INSPECT_KEY_FUNCTIONS
                    : file === join('helpers', 'unauthenticated-requests.ts')
                      ? UNAUTHENTICATED_KEY_FUNCTIONS
                      : file === join('helpers', 'account-request-counts.ts')
                        ? ACCOUNT_KEY_FUNCTIONS
                        : file === join('helpers', 'upstream-sign-in.ts')
                          ? UPSTREAM_KEY_FUNCTIONS
                          : file === join('helpers', 'ssf-poll.ts')
                            ? SSF_POLL_KEY_FUNCTIONS
                            : file ===
                                join('helpers', 'account-agent-limits.ts')
                              ? AGENT_KEY_FUNCTIONS
                              : file === join('routes', 'agent', 'index.ts')
                                ? NODE_KEY_FUNCTIONS
                                : file ===
                                    join('helpers', 'credential-limits.ts')
                                  ? CREDENTIAL_KEY_FUNCTIONS
                                  : PUBLIC_KEY_FUNCTIONS;
      for (const match of source.matchAll(/keyGenerator\s*:\s*([^,\n}]+)/g)) {
        keyGenerators += 1;
        if (!allowed.has(defined(match[1]).trim()))
          offenders.push(`${file}: ${match[0]}`);
      }
    }
    expect(keyGenerators).toBeGreaterThan(20);
    expect(offenders).toEqual([]);
  });
});
