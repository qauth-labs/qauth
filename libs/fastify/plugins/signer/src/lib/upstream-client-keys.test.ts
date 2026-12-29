import type { DbClient } from '@qauth-labs/infra-db';
import type { KekProvider } from '@qauth-labs/server-keys/custody';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { createUpstreamClientKeys } from './upstream-client-keys';

/**
 * When a provider's client-assertion keys reach this process's signer
 * (#1122): an import or a switch in its own transaction drops the signer's
 * key list once that transaction has committed; one in the caller's
 * transaction leaves it to the caller's `refreshSigner`, after its commit.
 * The store and the key factory are stand-ins: what they do is the
 * integration suites' (`admin-plugin-keys.integration.test.ts`).
 */

/** What happened, in order: a commit of the store's own transaction, a drop. */
const events = vi.hoisted(() => [] as string[]);
const failing = vi.hoisted(() => ({ import: false }));

vi.mock('./repository-key-stores', () => ({
  createRepositoryKeyStore: () => ({
    async transaction<T>(
      work: (tx: unknown) => Promise<T>,
      outer?: unknown
    ): Promise<T> {
      const result = await work(outer ?? 'own-tx');
      if (outer === undefined) events.push('commit');
      return result;
    },
    async lockRealm() {
      return undefined;
    },
    async listByRealm() {
      return [{ kid: 'NEXTKEY', algorithm: 'ES256' }];
    },
  }),
}));

vi.mock('@qauth-labs/server-keys/custody', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@qauth-labs/server-keys/custody')>();
  return {
    ...actual,
    createKeyFactory: () => ({
      async importKey(input: { kid: string; algorithm: string }) {
        if (failing.import) throw new Error('refused');
        return { kid: input.kid, algorithm: input.algorithm, status: 'active' };
      },
      async activateNextKey() {
        return { activatedKid: 'NEXTKEY', retiredKid: 'OLDKEY', activateAt: 1 };
      },
    }),
  };
});

const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const PROVIDER = 'oidc:apple';
const OUTER_TX = { outer: true } as unknown as DbClient;
const DROP = ['drop', REALM, 'upstream_client_assertion', PROVIDER].join(' ');

function keys(withSigner = true) {
  return createUpstreamClientKeys({
    db: {} as DbClient,
    kekProvider: {} as KekProvider,
    enabledSignatureAlgorithms: ['EdDSA'],
    hybridSigning: false,
    ...(withSigner
      ? {
          signerKeyLists: {
            drop: (
              realmId: string,
              purpose: string,
              scopeId: string | null
            ) => {
              events.push(['drop', realmId, purpose, scopeId].join(' '));
            },
          },
        }
      : {}),
  });
}

const importInput = {
  realmId: REALM,
  providerId: PROVIDER,
  algorithm: 'ES256',
  kid: 'APPLEKEY01',
  privateKeyPem: 'not read by the stand-in factory',
} as const;

beforeEach(() => {
  events.length = 0;
  failing.import = false;
});

describe('upstream client keys and the signer of this process (#1122)', () => {
  it('drops the signer’s key list once its own import transaction has committed', async () => {
    await keys().importKey(importInput);
    expect(events).toEqual(['commit', DROP]);
  });

  it('drops the signer’s key list once its own switch transaction has committed', async () => {
    await keys().activate({
      realmId: REALM,
      providerId: PROVIDER,
      kid: 'NEXTKEY',
    });
    expect(events).toEqual(['commit', DROP]);
  });

  it('leaves the drop to the caller of an outer transaction, which refreshSigner makes', async () => {
    const custody = keys();
    await custody.importKey({ ...importInput, tx: OUTER_TX });
    await custody.activate({
      realmId: REALM,
      providerId: PROVIDER,
      kid: 'NEXTKEY',
      tx: OUTER_TX,
    });
    expect(events).toEqual([]);

    custody.refreshSigner({ realmId: REALM, providerId: PROVIDER });
    expect(events).toEqual([DROP]);
  });

  it('drops nothing when the import fails', async () => {
    failing.import = true;
    await expect(keys().importKey(importInput)).rejects.toThrow('refused');
    expect(events).toEqual([]);
  });

  it('changes nothing without the signer’s key lists', async () => {
    const custody = keys(false);
    await custody.importKey(importInput);
    expect(() =>
      custody.refreshSigner({ realmId: REALM, providerId: PROVIDER })
    ).not.toThrow();
    expect(events).toEqual(['commit']);
  });
});
