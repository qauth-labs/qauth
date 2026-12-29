import type { FastifyInstance } from 'fastify';
import { assert, beforeEach, describe, expect, it, vi } from 'vitest';

// The deployment's CIMD tuning keys only: the switch and the trust policy are
// the realm's (#534), read through `fastify.policyStore` from `CIMD` below.
const { ENV, egressGet, ensureMinimumResponseTime } = vi.hoisted(() => ({
  ENV: {
    CIMD_CACHE_DEFAULT_TTL: 300,
    CIMD_CACHE_MAX_TTL: 3600,
    CIMD_MAX_DOCUMENT_BYTES: 65536,
    CIMD_FETCH_TIMEOUT_MS: 5000,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
    ID_JAG_ENABLED: false,
    ID_JAG_TRUSTED_ISSUERS: [] as string[],
  },
  egressGet: vi.fn(),
  ensureMinimumResponseTime: vi.fn(async () => undefined),
}));
vi.mock('../../config/env', () => ({ env: ENV }));

// Mock only the network layer; exercise the REAL CIMD resolver + the REAL
// pre-registered → CIMD priority logic. Errors thus originate inside cimd.ts,
// not the test file.
vi.mock('./egress-get', () => ({ egressGet }));
vi.mock('./timing', () => ({ ensureMinimumResponseTime }));

import { PolicyValidationError } from '@qauth-labs/fastify-plugin-realm-policy';
import { defined } from '@qauth-labs/shared-testing/defined';

import { blockedEgress, failedEgress } from '../../testing/egress';
import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import type { CimdPolicy } from './cimd-policy';
import {
  cimdSentinelSecretHash,
  isAgentClient,
  isCimdClient,
  isReservedCimdClientId,
  resolveClient,
} from './client-resolution';

const CIMD_ID = 'https://app.example.com/client.json';
const REALM = testRealm({ id: 'realm-1' });

/**
 * The realm's CIMD policy (#534), which every stub's policy store hands out
 * as `registration.cimd`: the seeded defaults before each test.
 */
const CIMD: { -readonly [K in keyof CimdPolicy]: CimdPolicy[K] } = {
  enabled: true,
  trustPolicy: 'accept-any-https',
  trustedDomains: [],
  deniedDomains: [],
};

function ok(body: unknown, headers: Record<string, string> = {}) {
  return { status: 200, body: JSON.stringify(body), headers };
}

type UpsertInput = Parameters<
  FastifyInstance['repositories']['oauthClients']['upsertCimdClient']
>[0];
type UpsertedRow = UpsertInput & {
  id: string;
  audience: null;
  dynamicRegisteredAt: null;
  createdAt: number;
  updatedAt: number;
  unusedSince: number | null;
};

/** The partial fake as the instance the code takes, its mocks still in reach. */
function asFastify<T extends object>(fake: T): FastifyInstance & T {
  return fake as unknown as FastifyInstance & T;
}

function fastifyStub() {
  const upserted: UpsertedRow[] = [];
  const store = new Map<string, string>();
  return {
    fastify: asFastify({
      redis: {
        get: vi.fn(async (k: string) => store.get(k) ?? null),
        set: vi.fn(async (k: string, v: string) => {
          store.set(k, v);
          return 'OK';
        }),
        del: vi.fn(
          async (...keys: string[]) =>
            keys.filter((k) => store.delete(k)).length
        ),
        incr: vi.fn(async (k: string) => {
          const next = Number(store.get(k) ?? 0) + 1;
          store.set(k, String(next));
          return next;
        }),
        expire: vi.fn(async () => 1),
      },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      repositories: {
        refreshTokens: { revokeAllForClient: vi.fn(async () => 2) },
        protectedResources: {
          findByResource: vi.fn(
            async (): Promise<
              | { resource: string; status?: string; vouched?: boolean }
              | undefined
            > => undefined
          ),
        },
        oauthClients: {
          findByClientId: vi.fn(),
          upsertCimdClient: vi.fn(async (row: UpsertInput) => {
            const persisted: UpsertedRow = {
              ...row,
              id: '11111111-1111-1111-1111-111111111111',
              audience: null,
              dynamicRegisteredAt: null,
              createdAt: 1,
              updatedAt: 1,
              unusedSince: 1,
            };
            upserted.push(persisted);
            return persisted;
          }),
        },
      },
      passwordHasher: { hashPassword: vi.fn(async () => 'argon2id$sentinel') },
      policyStore: testPolicyStore({}, { registration: { cimd: CIMD } }),
    }),
    upserted,
    store,
  };
}

beforeEach(() => {
  egressGet.mockReset();
  ENV.ID_JAG_ENABLED = false;
  ENV.ID_JAG_TRUSTED_ISSUERS = [];
  CIMD.enabled = true;
  CIMD.trustPolicy = 'accept-any-https';
  CIMD.trustedDomains = [];
});

describe('resolveClient — pre-registered → CIMD priority (MCP 2025-11-25)', () => {
  it('returns a pre-registered client without consulting CIMD (priority 1)', async () => {
    const { fastify } = fastifyStub();
    const preReg = {
      id: 'db-uuid',
      clientId: 'app-123',
      redirectUris: [],
      metadata: null,
    };
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(preReg);

    const { client } = await resolveClient(fastify, REALM, 'app-123');

    expect(client).toBe(preReg);
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('a pre-registered URL client_id still wins over a re-fetch (priority 1)', async () => {
    const { fastify } = fastifyStub();
    const preReg = {
      id: 'db-uuid',
      clientId: CIMD_ID,
      redirectUris: [],
      metadata: null,
    };
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(preReg);

    const { client } = await resolveClient(fastify, REALM, CIMD_ID);

    expect(client).toBe(preReg);
    expect(egressGet).not.toHaveBeenCalled();
  });

  // ADR-012 §3: the metadata document is the management surface. A
  // materialised row is a cache of it, so every resolution re-applies the
  // document, CIMD_ENABLED and the trust policy.
  describe('re-resolves a materialised CIMD client on every use', () => {
    const DOC = {
      client_id: CIMD_ID,
      client_name: 'Example',
      redirect_uris: ['https://app.example.com/cb'],
    };

    async function materialise() {
      const stub = fastifyStub();
      stub.fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
        undefined
      );
      egressGet.mockResolvedValue(ok(DOC));
      const { client } = await resolveClient(stub.fastify, REALM, CIMD_ID);
      expect(client).not.toBeNull();
      // From here on the row exists, exactly as after a first authorize.
      stub.fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
        stub.upserted[0]
      );
      stub.fastify.repositories.oauthClients.upsertCimdClient.mockClear();
      stub.fastify.redis.get.mockResolvedValue(null); // expire the document cache
      return stub;
    }

    it('applies an edited document (new redirect_uris) to the stored client', async () => {
      const { fastify } = await materialise();
      egressGet.mockResolvedValue(
        ok({ ...DOC, redirect_uris: ['https://app.example.com/new-cb'] })
      );

      const { client } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).toHaveBeenCalledOnce();
      expect(client?.redirectUris).toEqual(['https://app.example.com/new-cb']);
    });

    it('writes nothing when the document is unchanged', async () => {
      const { fastify, upserted } = await materialise();
      egressGet.mockResolvedValue(ok(DOC));

      const { client } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client).toBe(upserted[0]);
      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).not.toHaveBeenCalled();
    });

    // Regression (ANT-2026-AF8IKIPI): `canonicalJson` sorted object keys with
    // `localeCompare`. ICU collation is quadratic in a run of combining marks
    // that are out of canonical order, once per comparison, and JWK member
    // names are the document author's — a stored row keeps whatever an earlier
    // document carried.
    it('compares the stored key set with the document without collating member names', async () => {
      const marks = [
        0x345, 0x35d, 0x35c, 0x315, 0x301, 0x316, 0x31b, 0x321, 0x711, 0x670,
        0x334,
      ];
      const storedJwk: Record<string, unknown> = {
        kty: 'EC',
        ['й' +
        marks.map((mark) => String.fromCharCode(mark).repeat(800)).join('')]: 0,
      };
      // Names before and after 'й' in turns keep the long name where the sort
      // compares it again and again.
      for (let n = 0; n < 30; n++) {
        storedJwk['а' + String.fromCharCode(0x430 + n)] = 0;
        storedJwk['я' + String.fromCharCode(0x430 + n)] = 0;
      }
      const { fastify, upserted } = await materialise();
      fastify.repositories.oauthClients.findByClientId.mockResolvedValue({
        ...upserted[0],
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: { keys: [storedJwk] },
      });
      egressGet.mockResolvedValue(
        ok({
          ...DOC,
          token_endpoint_auth_method: 'private_key_jwt',
          jwks: { keys: [{ kty: 'EC', crv: 'P-256', x: 'abc', y: 'def' }] },
        })
      );

      const startedAt = performance.now();
      const { client } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(performance.now() - startedAt).toBeLessThan(1000);
      expect(client).not.toBeNull();
      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).toHaveBeenCalledOnce();
    }, 60_000);

    it('fails closed once CIMD is switched off, even for a stored client', async () => {
      const { fastify } = await materialise();
      CIMD.enabled = false;

      const { client, reason } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client).toBeNull();
      expect(reason).toBeDefined();
    });

    it('fails closed once the host leaves the trust allowlist', async () => {
      const { fastify } = await materialise();
      CIMD.trustPolicy = 'allowlist';
      CIMD.trustedDomains = ['other.example.com'];

      const { client } = await resolveClient(fastify, REALM, CIMD_ID);
      expect(client).toBeNull();
    });

    // ANT-2026-D0XJAT8S follow-up: a document that adds a redirect URI
    // registration would refuse is refused whole, and the client already
    // materialised from its earlier version stops resolving (fail closed).
    it('fails closed once the document lists a redirect_uri registration would refuse', async () => {
      const { fastify } = await materialise();
      egressGet.mockResolvedValue(
        ok(
          {
            ...DOC,
            redirect_uris: [
              ...DOC.redirect_uris,
              'http://app.example.com/plain',
            ],
          },
          { 'cache-control': 'no-store' }
        )
      );
      // The earlier document is still cached; drop it as its TTL would.
      fastify.redis.get.mockResolvedValue(null);

      const { client, reason } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client).toBeNull();
      expect(reason).toMatch(/^CIMD document refused: invalid_redirect_uri: /);
      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).not.toHaveBeenCalled();
    });

    it('fails closed when the document can no longer be fetched', async () => {
      const { fastify } = await materialise();
      egressGet.mockResolvedValue({ status: 404, body: '', headers: {} });

      const { client, failure } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client).toBeNull();
      expect(failure).toBe('refused');
      // Refused is not the client_id mismatch: nothing is revoked.
      expect(
        fastify.repositories.refreshTokens.revokeAllForClient
      ).not.toHaveBeenCalled();
    });

    it('never lets the document re-enable a client the server disabled', async () => {
      const { fastify, upserted } = await materialise();
      fastify.repositories.oauthClients.findByClientId.mockResolvedValue({
        ...upserted[0],
        enabled: false,
      });
      egressGet.mockResolvedValue(
        ok({ ...DOC, redirect_uris: ['https://app.example.com/new-cb'] })
      );

      await resolveClient(fastify, REALM, CIMD_ID);

      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).toHaveBeenCalledWith(expect.objectContaining({ enabled: false }));
    });

    // ANT-2026-DR5XI3LV: `suspended` is operator state. A re-resolution never
    // writes it, so the document can neither clear a suspension nor race one.
    it('never writes `suspended`, so the document cannot lift an operator suspension', async () => {
      const { fastify, upserted } = await materialise();
      const suspendedRow = {
        ...upserted[0],
        suspended: true,
        suspendedAt: 1_700,
      };
      fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
        suspendedRow
      );
      egressGet.mockResolvedValue(
        ok({
          ...DOC,
          client_name: 'Renamed by its host',
          redirect_uris: ['https://app.example.com/cb'],
        })
      );

      await resolveClient(fastify, REALM, CIMD_ID);

      const write =
        fastify.repositories.oauthClients.upsertCimdClient.mock.calls[0]?.[0];
      expect(write).not.toHaveProperty('suspended');
      expect(write).not.toHaveProperty('suspendedAt');
    });

    it('hands back the suspended row when the document is unchanged', async () => {
      const { fastify, upserted } = await materialise();
      const suspendedRow = {
        ...upserted[0],
        suspended: true,
        suspendedAt: 1_700,
      };
      fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
        suspendedRow
      );
      egressGet.mockResolvedValue(ok(DOC));

      const { client } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client?.suspended).toBe(true);
      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).not.toHaveBeenCalled();
    });
  });

  it('materialises a CIMD client when not pre-registered (priority 2)', async () => {
    const { fastify, upserted } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    egressGet.mockResolvedValue(
      ok({
        client_id: CIMD_ID,
        client_name: 'Example',
        redirect_uris: ['https://app.example.com/cb'],
      })
    );

    const { client } = await resolveClient(fastify, REALM, CIMD_ID);

    expect(client).not.toBeNull();
    assert.isNotNull(client);
    expect(client.clientId).toBe(CIMD_ID);
    expect(client.redirectUris).toEqual(['https://app.example.com/cb']);
    // Persisted as a public client so auth-code / refresh / audit FKs hold.
    expect(upserted[0]?.tokenEndpointAuthMethod).toBe('none');
    expect(upserted[0]?.requirePkce).toBe(true);
    expect(isCimdClient(client)).toBe(true);
  });

  // Regression (DoS / OWASP API4): the unauthenticated CIMD resolution path
  // must NOT invoke the CPU/memory-intensive Argon2id KDF. It stores a
  // synchronously-built, well-formed argon2id sentinel instead.
  it('does NOT run Argon2id on the unauthenticated CIMD path (DoS guard)', async () => {
    const { fastify, upserted } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    egressGet.mockResolvedValue(
      ok({
        client_id: CIMD_ID,
        client_name: 'Example',
        redirect_uris: ['https://app.example.com/cb'],
      })
    );

    await resolveClient(fastify, REALM, CIMD_ID);

    expect(fastify.passwordHasher.hashPassword).not.toHaveBeenCalled();
    // Sentinel is shaped like a genuine argon2id PHC string.
    expect(upserted[0]?.clientSecretHash).toMatch(
      /^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$/
    );
  });

  it('returns null + reason when CIMD resolution fails (client_id ≠ URL)', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    // Document claims a different client_id than the URL it was fetched from.
    egressGet.mockResolvedValue(
      ok({
        client_id: 'https://evil.example/other.json',
        client_name: 'Impostor',
        redirect_uris: ['https://evil.example/cb'],
      })
    );

    const { client, reason, failure } = await resolveClient(
      fastify,
      REALM,
      CIMD_ID
    );

    expect(client).toBeNull();
    expect(reason).toMatch(/does not match/);
    expect(failure).toBe('refused');
    // Never materialised a row for the rejected document, and with no row
    // there are no refresh tokens to revoke.
    expect(
      fastify.repositories.oauthClients.upsertCimdClient
    ).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeAllForClient
    ).not.toHaveBeenCalled();
  });

  it('cimdSentinelSecretHash returns a unique, well-formed, unverifiable argon2id string', () => {
    const a = cimdSentinelSecretHash();
    const b = cimdSentinelSecretHash();
    expect(a).toMatch(/^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+$/);
    expect(a).not.toBe(b); // random salt + digest each call
  });

  it('returns null for an unknown opaque client_id (priority 3, no CIMD attempt)', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );

    const { client, reason } = await resolveClient(
      fastify,
      REALM,
      'totally-unknown'
    );

    expect(client).toBeNull();
    expect(reason).toBe('invalid_client');
    expect(egressGet).not.toHaveBeenCalled();
  });
});

// CIMD -03 §6.1 and §10.1 (#1178).
describe('resolveClient — CIMD -03 failures (#1178)', () => {
  const DOC = {
    client_id: CIMD_ID,
    client_name: 'Example',
    redirect_uris: ['https://app.example.com/cb'],
  };

  /** A client materialised from a document QAuth fetched and kept. */
  async function materialised() {
    const stub = fastifyStub();
    stub.fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    egressGet.mockResolvedValue(ok(DOC, { 'cache-control': 'max-age=60' }));
    await resolveClient(stub.fastify, REALM, CIMD_ID);
    stub.fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      stub.upserted[0]
    );
    stub.fastify.repositories.oauthClients.upsertCimdClient.mockClear();
    egressGet.mockReset();
    return stub;
  }

  /** Expire the fresh copy, as its max-age would; the last valid one stays. */
  function expireFreshCopy(store: Map<string, string>) {
    for (const key of [...store.keys()])
      if (key.startsWith('cimd:doc:')) store.delete(key);
  }

  it('keeps the client, from its last valid document, when a refetch times out', async () => {
    const { fastify, store, upserted } = await materialised();
    expireFreshCopy(store);
    egressGet.mockRejectedValue(failedEgress('timed out'));

    const { client, failure } = await resolveClient(fastify, REALM, CIMD_ID);

    expect(client).toBe(upserted[0]);
    expect(failure).toBeUndefined();
    expect(
      fastify.repositories.refreshTokens.revokeAllForClient
    ).not.toHaveBeenCalled();
  });

  it('answers a transient failure, and revokes nothing, when no valid document is kept', async () => {
    const { fastify, store } = await materialised();
    store.clear();
    egressGet.mockResolvedValue({ status: 503, body: '', headers: {} });

    const resolution = await resolveClient(fastify, REALM, CIMD_ID);

    expect(resolution).toEqual({
      client: null,
      reason: 'cimd_document_unavailable',
      failure: 'transient',
    });
    expect(
      fastify.repositories.refreshTokens.revokeAllForClient
    ).not.toHaveBeenCalled();
    expect(
      fastify.repositories.oauthClients.upsertCimdClient
    ).not.toHaveBeenCalled();
  });

  it('answers a host with a private address as one that does not resolve', async () => {
    const unknown = await materialised();
    unknown.store.clear();
    egressGet.mockRejectedValue(failedEgress('the name did not resolve'));
    const unresolved = await resolveClient(unknown.fastify, REALM, CIMD_ID);

    const internal = await materialised();
    egressGet.mockRejectedValue(
      blockedEgress('it resolves to a private address')
    );
    internal.store.clear();
    const blocked = await resolveClient(internal.fastify, REALM, CIMD_ID);

    expect(blocked.failure).toBe('transient');
    expect(blocked.failure).toBe(unresolved.failure);
    // The event still tells them apart.
    expect(blocked.reason).toBe('cimd_document_blocked');
    expect(unresolved.reason).toBe('cimd_document_unavailable');
  });

  it('keeps the client, from its last valid document, when its host has a private address now', async () => {
    const { fastify, store } = await materialised();
    expireFreshCopy(store);
    egressGet.mockRejectedValue(
      blockedEgress('it resolves to a private address')
    );

    expect(
      (await resolveClient(fastify, REALM, CIMD_ID)).client
    ).not.toBeNull();
  });

  it('holds both answers to one minimum time', async () => {
    for (const failure of [blockedEgress('private'), failedEgress('unknown')]) {
      const { fastify, store } = await materialised();
      store.clear();
      egressGet.mockRejectedValue(failure);
      ensureMinimumResponseTime.mockClear();
      await resolveClient(fastify, REALM, CIMD_ID);
      expect(ensureMinimumResponseTime).toHaveBeenCalledOnce();
    }
  });

  it('decides on the client as it is after the fetch, when the document did not change', async () => {
    const { fastify, store, upserted } = await materialised();
    expireFreshCopy(store);
    const live = { ...upserted[0], suspended: true };
    egressGet.mockImplementation(async () => {
      // An operator suspends the client while its host holds the answer.
      fastify.repositories.oauthClients.findByClientId.mockResolvedValue(live);
      return ok(DOC, { 'cache-control': 'max-age=60' });
    });

    const { client } = await resolveClient(fastify, REALM, CIMD_ID);

    expect(client).toBe(live);
    expect(
      fastify.repositories.oauthClients.upsertCimdClient
    ).not.toHaveBeenCalled();
  });

  it('knows no client that was deleted while its document was fetched', async () => {
    const { fastify, store } = await materialised();
    expireFreshCopy(store);
    egressGet.mockImplementation(async () => {
      fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
        undefined
      );
      return ok(DOC, { 'cache-control': 'max-age=60' });
    });

    expect(await resolveClient(fastify, REALM, CIMD_ID)).toMatchObject({
      client: null,
      failure: 'unknown',
    });
  });

  it("revokes the client's refresh tokens when its document names another client_id", async () => {
    const { fastify, store, upserted } = await materialised();
    expireFreshCopy(store);
    egressGet.mockResolvedValue(
      ok({ ...DOC, client_id: 'https://app.example.com/other.json' })
    );

    const { client, failure } = await resolveClient(fastify, REALM, CIMD_ID);

    expect(client).toBeNull();
    expect(failure).toBe('refused');
    expect(
      fastify.repositories.refreshTokens.revokeAllForClient
    ).toHaveBeenCalledExactlyOnceWith(
      upserted[0]?.id,
      'cimd_client_id_mismatch'
    );
    expect(fastify.log.warn).toHaveBeenCalledWith(
      { clientId: CIMD_ID, revokedRefreshTokens: 2 },
      'CIMD document names another client_id: the client refresh tokens were revoked'
    );
    // And the last valid copy is gone: a later timeout brings nothing back.
    egressGet.mockReset();
    egressGet.mockRejectedValue(failedEgress('timed out'));
    expect((await resolveClient(fastify, REALM, CIMD_ID)).failure).toBe(
      'transient'
    );
  });

  // Review of #1279: a failed revocation write was forgotten, and a document
  // fixed before a retry brought the client back with its refresh tokens.
  describe('when the revocation a mismatch owes fails', () => {
    async function mismatchWithFailedRevocation() {
      const stub = await materialised();
      expireFreshCopy(stub.store);
      egressGet.mockResolvedValue(
        ok({ ...DOC, client_id: 'https://app.example.com/other.json' })
      );
      const revoke = stub.fastify.repositories.refreshTokens.revokeAllForClient;
      revoke.mockRejectedValueOnce(new Error('connection terminated'));
      await expect(resolveClient(stub.fastify, REALM, CIMD_ID)).rejects.toThrow(
        'connection terminated'
      );
      // The document is right again.
      egressGet.mockReset();
      egressGet.mockResolvedValue(ok(DOC, { 'cache-control': 'max-age=60' }));
      return stub;
    }

    it('revokes before the client resolves again from its fixed document', async () => {
      const { fastify, store, upserted } = await mismatchWithFailedRevocation();
      const revoke = fastify.repositories.refreshTokens.revokeAllForClient;

      const { client } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client).toBe(upserted[0]);
      expect(revoke).toHaveBeenCalledTimes(2);
      expect(revoke).toHaveBeenLastCalledWith(
        upserted[0]?.id,
        'cimd_client_id_mismatch'
      );
      expect(
        [...store.keys()].some((key) => key.startsWith('cimd:revoke-owed:'))
      ).toBe(false);
      // Settled: the next resolution revokes nothing.
      await resolveClient(fastify, REALM, CIMD_ID);
      expect(revoke).toHaveBeenCalledTimes(2);
    });

    it('refuses the client while the revocation keeps failing', async () => {
      const { fastify } = await mismatchWithFailedRevocation();
      fastify.repositories.refreshTokens.revokeAllForClient.mockRejectedValueOnce(
        new Error('connection terminated')
      );

      const { client, failure } = await resolveClient(fastify, REALM, CIMD_ID);

      expect(client).toBeNull();
      expect(failure).toBe('refused');
    });
  });

  it('leaves no revocation owed once a mismatch revocation went through', async () => {
    const { fastify, store } = await materialised();
    expireFreshCopy(store);
    egressGet.mockResolvedValue(
      ok({ ...DOC, client_id: 'https://app.example.com/other.json' })
    );

    await resolveClient(fastify, REALM, CIMD_ID);

    expect(
      [...store.keys()].some((key) => key.startsWith('cimd:revoke-owed:'))
    ).toBe(false);
  });

  it("refuses the realm's own issuer identifier as a client_id, before any fetch (-03 §10.1)", async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    const realm = testRealm({
      id: 'realm-1',
      issuer: 'https://auth.example.com/realms/acme',
    });

    const resolution = await resolveClient(
      fastify,
      realm,
      'https://auth.example.com/realms/acme'
    );

    expect(resolution).toEqual({
      client: null,
      reason: 'cimd_client_id_confusable',
      failure: 'refused',
    });
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('refuses the identifier of a protected resource registered in the realm, before any fetch (-03 §10.1)', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    fastify.repositories.protectedResources.findByResource.mockResolvedValue({
      resource: 'https://mcp.example.com/mcp',
    });

    const resolution = await resolveClient(
      fastify,
      REALM,
      'https://mcp.example.com/mcp'
    );

    expect(resolution).toEqual({
      client: null,
      reason: 'cimd_client_id_confusable',
      failure: 'refused',
    });
    expect(
      fastify.repositories.protectedResources.findByResource
    ).toHaveBeenCalledWith(REALM.id, 'https://mcp.example.com/mcp');
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('reserves no identifier for a registration no admin has ever approved, unless one disabled it', async () => {
    const { fastify } = fastifyStub();
    const resource = 'https://mcp.example.com/mcp';
    const reserved = async (row: { status: string; vouched: boolean }) => {
      fastify.repositories.protectedResources.findByResource.mockResolvedValue({
        resource,
        ...row,
      });
      return isReservedCimdClientId(fastify, REALM, resource);
    };
    expect(await reserved({ status: 'pending', vouched: false })).toBe(false);
    expect(await reserved({ status: 'rejected', vouched: false })).toBe(false);
    expect(await reserved({ status: 'disabled', vouched: false })).toBe(true);
    expect(await reserved({ status: 'pending', vouched: true })).toBe(true);
    expect(await reserved({ status: 'approved', vouched: false })).toBe(false);
    expect(await reserved({ status: 'approved', vouched: true })).toBe(true);
  });

  it('refuses a trusted ID-JAG issuer as a client_id while ID-JAG is on (-03 §10.1)', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    egressGet.mockResolvedValue(
      ok({ ...DOC, client_id: 'https://idp.example.com/tenant' })
    );
    ENV.ID_JAG_TRUSTED_ISSUERS = ['https://idp.example.com/tenant'];

    // Off: an ordinary URL, fetched.
    expect(
      (await resolveClient(fastify, REALM, 'https://idp.example.com/tenant'))
        .client
    ).not.toBeNull();
    ENV.ID_JAG_ENABLED = true;
    egressGet.mockClear();
    expect(
      (await resolveClient(fastify, REALM, 'https://idp.example.com/tenant'))
        .failure
    ).toBe('refused');
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('refuses a trusted ID-JAG issuer listed with a trailing slash, as ID-JAG compares it', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    ENV.ID_JAG_ENABLED = true;
    ENV.ID_JAG_TRUSTED_ISSUERS = ['https://idp.example.com/tenant/'];

    expect(
      (await resolveClient(fastify, REALM, 'https://idp.example.com/tenant'))
        .failure
    ).toBe('refused');
    expect(egressGet).not.toHaveBeenCalled();
  });
});

describe('resolveClient — the CIMD policy of the realm it is given (#534)', () => {
  const DOC = {
    client_id: CIMD_ID,
    client_name: 'Example',
    redirect_uris: ['https://app.example.com/cb'],
  };
  const OPEN = testRealm({ id: 'realm-open', name: 'open' });
  const CLOSED = testRealm({ id: 'realm-closed', name: 'closed' });

  /** A stub whose policy store hands each realm its own CIMD policy, by id. */
  function twoRealmStub(policies: Record<string, CimdPolicy>) {
    const stub = fastifyStub();
    const stores = Object.fromEntries(
      Object.entries(policies).map(([id, cimd]) => [
        id,
        testPolicyStore({}, { registration: { cimd } }),
      ])
    );
    Object.assign(stub.fastify, {
      policyStore: {
        ofRealm: vi.fn((row: { id: string }) =>
          defined(stores[row.id]).ofRealm(row as never)
        ),
      },
    });
    stub.fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    egressGet.mockResolvedValue(ok(DOC));
    return stub;
  }

  it('resolves a URL client_id in a realm that accepts any host and refuses it in one whose allowlist is empty, whatever was cached', async () => {
    const { fastify } = twoRealmStub({
      [OPEN.id]: {
        enabled: true,
        trustPolicy: 'accept-any-https',
        trustedDomains: [],
        deniedDomains: [],
      },
      [CLOSED.id]: {
        enabled: true,
        trustPolicy: 'allowlist',
        trustedDomains: [],
        deniedDomains: [],
      },
    });

    const open = await resolveClient(fastify, OPEN, CIMD_ID);
    const closed = await resolveClient(fastify, CLOSED, CIMD_ID);

    expect(open.client).toMatchObject({ realmId: OPEN.id, clientId: CIMD_ID });
    expect(closed).toEqual({
      client: null,
      reason: 'client_id host is not in the CIMD trust allowlist',
      failure: 'refused',
    });
    // One fetch, for the open realm; the document it cached served no other.
    expect(egressGet).toHaveBeenCalledOnce();
    expect(
      fastify.repositories.oauthClients.upsertCimdClient
    ).toHaveBeenCalledOnce();
    expect(
      fastify.policyStore.ofRealm.mock.calls.map(
        ([row]: [{ id: string }]) => row.id
      )
    ).toEqual([OPEN.id, CLOSED.id]);
  });

  it('treats a URL client_id as unknown in a realm with CIMD switched off', async () => {
    const { fastify } = twoRealmStub({
      [CLOSED.id]: {
        enabled: false,
        trustPolicy: 'accept-any-https',
        trustedDomains: [],
        deniedDomains: [],
      },
    });

    const cimd = await resolveClient(fastify, CLOSED, CIMD_ID);
    const unknown = await resolveClient(fastify, CLOSED, 'totally-unknown');

    expect(cimd).toEqual({
      client: null,
      reason: 'invalid_client',
      failure: 'unknown',
    });
    expect(cimd).toEqual(unknown);
    expect(egressGet).not.toHaveBeenCalled();
    expect(
      fastify.repositories.oauthClients.upsertCimdClient
    ).not.toHaveBeenCalled();
  });

  it('reads no policy for a pre-registered client', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue({
      id: 'db-uuid',
      clientId: 'app-123',
      redirectUris: [],
      metadata: null,
    });

    await resolveClient(fastify, REALM, 'app-123');

    expect(fastify.policyStore.ofRealm).not.toHaveBeenCalled();
  });

  it('fails with the store error, not an unknown client, when the realm stores policies the schema refuses', async () => {
    const { fastify } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockResolvedValue(
      undefined
    );
    const refused = new PolicyValidationError(
      'the stored policies are not valid',
      []
    );
    fastify.policyStore.ofRealm.mockImplementation(() => {
      throw refused;
    });

    await expect(resolveClient(fastify, REALM, CIMD_ID)).rejects.toBe(refused);
    expect(egressGet).not.toHaveBeenCalled();
  });
});

describe('isAgentClient — fail-closed agent classification (ADR-007 §2)', () => {
  it('is true only for a strict isAgent === true', () => {
    expect(isAgentClient({ isAgent: true })).toBe(true);
  });

  it('is false for a standard client', () => {
    expect(isAgentClient({ isAgent: false })).toBe(false);
  });

  it('fails closed for missing / null / undefined (treats as non-agent, never throws)', () => {
    // A client omitting the flag is the real escalation direction — it must
    // read as NOT an agent, not as truthy and not as an error.
    expect(isAgentClient({})).toBe(false);
    expect(isAgentClient(null)).toBe(false);
    expect(isAgentClient(undefined)).toBe(false);
  });
});

describe('resolveClient — new CIMD clients of one domain', () => {
  const idOf = (host: string) => `https://${host}/client.json`;

  function stub() {
    const { fastify, store, upserted } = fastifyStub();
    fastify.repositories.oauthClients.findByClientId.mockImplementation(
      async (_realmId: string, clientId: string) =>
        upserted.find((row) => row.clientId === clientId)
    );
    egressGet.mockImplementation(async (_fastify: unknown, url: string) =>
      ok(
        {
          client_id: url,
          client_name: 'Example',
          redirect_uris: ['https://app.example.com/cb'],
        },
        { 'cache-control': 'max-age=60' }
      )
    );
    return { fastify, store, upserted };
  }

  const cached = (store: Map<string, string>) =>
    [...store.keys()].filter((key) => key.startsWith('cimd:doc:')).length;

  it('refuses the 51st within an hour for now, storing and caching nothing for it', async () => {
    const { fastify, store, upserted } = stub();
    for (let n = 0; n < 50; n += 1) {
      const { client } = await resolveClient(
        fastify,
        REALM,
        idOf(`h${n}.example.com`)
      );
      expect(client).not.toBeNull();
    }

    await expect(
      resolveClient(fastify, REALM, idOf('h50.example.com'))
    ).resolves.toEqual({
      client: null,
      reason: 'cimd_new_client_limit',
      failure: 'transient',
    });
    expect(upserted).toHaveLength(50);
    expect(cached(store)).toBe(50);

    // Those the realm has go on, and so do other domains and other realms.
    expect(
      (await resolveClient(fastify, REALM, idOf('h0.example.com'))).client
    ).not.toBeNull();
    expect(
      (await resolveClient(fastify, REALM, idOf('app.example.net'))).client
    ).not.toBeNull();
    const other = testRealm({ id: 'realm-2' });
    expect(
      (await resolveClient(fastify, other, idOf('h51.example.com'))).client
    ).not.toBeNull();
  });

  it('counts valid documents only', async () => {
    const { fastify } = stub();
    egressGet.mockResolvedValue({ status: 404, body: '', headers: {} });
    for (let n = 0; n < 60; n += 1)
      await resolveClient(fastify, REALM, idOf(`h${n}.example.com`));
    expect(fastify.redis.incr).not.toHaveBeenCalled();
  });

  it('does not count a domain the realm allowlisted', async () => {
    const { fastify, upserted } = stub();
    CIMD.trustPolicy = 'allowlist';
    CIMD.trustedDomains = ['*.example.com'];
    for (let n = 0; n < 55; n += 1)
      await resolveClient(fastify, REALM, idOf(`h${n}.example.com`));
    expect(upserted).toHaveLength(55);
  });

  it('caches no more documents of new clients past the bound of the realm, and still resolves them', async () => {
    const { fastify, store, upserted } = stub();
    for (let n = 0; n < 1_005; n += 1) {
      const { client } = await resolveClient(
        fastify,
        REALM,
        idOf(`app.domain-${n}.com`)
      );
      expect(client).not.toBeNull();
    }
    expect(cached(store)).toBe(1_000);

    // Asked for again, now that the realm has their rows, they are not cached either.
    for (let n = 1_000; n < 1_005; n += 1) {
      const { client } = await resolveClient(
        fastify,
        REALM,
        idOf(`app.domain-${n}.com`)
      );
      expect(client).not.toBeNull();
    }
    expect(cached(store)).toBe(1_000);

    // A client that obtained a token is cached whatever the count.
    defined(upserted[1_004]).unusedSince = null;
    await resolveClient(fastify, REALM, idOf('app.domain-1004.com'));
    expect(cached(store)).toBe(1_001);
  });
});
