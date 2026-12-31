import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { envMock } = vi.hoisted(() => ({
  envMock: {
    WALLET_FEDERATION_ENABLED: true,
    OID4VP_TRUSTED_ISSUERS: {} as Record<string, readonly string[]>,
  },
}));

vi.mock('../../config/env', () => ({ env: envMock }));

import {
  isWalletAttributeIssuerStillTrusted,
  resolveRealmTrustRegistry,
} from './wallet-issuer-trust';

function makeFastify(
  realm?: { id: string; name: string } | null
): FastifyInstance {
  return {
    repositories: {
      realms: { findById: vi.fn().mockResolvedValue(realm ?? undefined) },
    },
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  } as unknown as FastifyInstance;
}

beforeEach(() => {
  vi.clearAllMocks();
  envMock.WALLET_FEDERATION_ENABLED = true;
  envMock.OID4VP_TRUSTED_ISSUERS = {};
});

describe('resolveRealmTrustRegistry — never permissive (#236)', () => {
  it('reads the allowlist by realm NAME, and still refuses an unbranded issuer', async () => {
    // Two properties in one: the map is keyed on `realms.name` (an operator
    // cannot know the database-minted uuid), and a hand-built issuer object is
    // refused even when its identifier is on the list — `createStaticIssuerAllowlist`
    // re-checks the `ValidatedIssuer` brand, which is what stops a raw `iss`
    // from being trusted.
    envMock.OID4VP_TRUSTED_ISSUERS = { master: ['https://issuer.example'] };
    const fastify = makeFastify({ id: 'realm-1', name: 'master' });
    const registry = await resolveRealmTrustRegistry(fastify, 'realm-1');

    expect(fastify.repositories.realms.findById).toHaveBeenCalledWith(
      'realm-1'
    );
    expect(
      registry.isTrusted({ identifier: 'https://issuer.example' } as never)
    ).toBe(false);
  });

  it('trusts nobody for a realm that cannot be read', async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = { master: ['https://issuer.example'] };
    const registry = await resolveRealmTrustRegistry(
      makeFastify(null),
      'realm-1'
    );

    expect(
      registry.isTrusted({ identifier: 'https://issuer.example' } as never)
    ).toBe(false);
  });

  it('contains a repository failure and still returns a deny-all registry', async () => {
    // An unreadable realm must land on deny-all, not on a 500 an attacker can
    // tell apart from a refusal.
    const fastify = {
      repositories: {
        realms: { findById: vi.fn().mockRejectedValue(new Error('db down')) },
      },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    } as unknown as FastifyInstance;

    const registry = await resolveRealmTrustRegistry(fastify, 'realm-1');

    expect(
      registry.isTrusted({ identifier: 'https://issuer.example' } as never)
    ).toBe(false);
    expect(fastify.log.error).toHaveBeenCalled();
  });

  it('trusts nobody for a realm absent from the configured map', async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = { other: ['https://issuer.example'] };
    const registry = await resolveRealmTrustRegistry(
      makeFastify({ id: 'realm-1', name: 'master' }),
      'realm-1'
    );

    expect(
      registry.isTrusted({ identifier: 'https://issuer.example' } as never)
    ).toBe(false);
  });
});

describe('isWalletAttributeIssuerStillTrusted — no wallet claim outlives its issuer (ANT-2026-ULJIA4P4)', () => {
  const PROVENANCE = {
    issuer: 'https://issuer.example',
    issuer_key_resolution: 'issuer-metadata',
  };
  /** The account, as the caller read it in the request's realm (#489). */
  const ACCOUNT = { id: 'user-1', realmId: 'realm-1' };

  function fastifyFor(realmName = 'master'): FastifyInstance {
    return {
      repositories: {
        realms: {
          findById: vi
            .fn()
            .mockResolvedValue({ id: 'realm-1', name: realmName }),
        },
      },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    } as unknown as FastifyInstance;
  }

  it("is true while the account's realm still trusts the recorded issuer", async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = { master: ['https://issuer.example'] };
    const fastify = fastifyFor();

    await expect(
      isWalletAttributeIssuerStillTrusted(fastify, ACCOUNT, PROVENANCE)
    ).resolves.toBe(true);
    // The account's realm, as the caller read it: no second lookup by user id.
    expect(fastify.repositories.realms.findById).toHaveBeenCalledWith(
      'realm-1'
    );
  });

  it('is false once the operator removes the issuer from OID4VP_TRUSTED_ISSUERS', async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = {
      master: ['https://another-issuer.example'],
    };

    await expect(
      isWalletAttributeIssuerStillTrusted(fastifyFor(), ACCOUNT, PROVENANCE)
    ).resolves.toBe(false);
  });

  it('is false while wallet federation is switched off', async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = { master: ['https://issuer.example'] };
    envMock.WALLET_FEDERATION_ENABLED = false;

    await expect(
      isWalletAttributeIssuerStillTrusted(fastifyFor(), ACCOUNT, PROVENANCE)
    ).resolves.toBe(false);
  });

  it('is false for a row that recorded no provenance, without reading the realm', async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = { master: ['https://issuer.example'] };
    const fastify = fastifyFor();

    await expect(
      isWalletAttributeIssuerStillTrusted(fastify, ACCOUNT, null)
    ).resolves.toBe(false);
    expect(fastify.repositories.realms.findById).not.toHaveBeenCalled();
  });

  it("is false when the account's realm cannot be read", async () => {
    envMock.OID4VP_TRUSTED_ISSUERS = { master: ['https://issuer.example'] };
    const fastify = fastifyFor();
    (
      fastify.repositories.realms.findById as ReturnType<typeof vi.fn>
    ).mockRejectedValue(new Error('db down'));

    await expect(
      isWalletAttributeIssuerStillTrusted(fastify, ACCOUNT, PROVENANCE)
    ).resolves.toBe(false);
  });
});
