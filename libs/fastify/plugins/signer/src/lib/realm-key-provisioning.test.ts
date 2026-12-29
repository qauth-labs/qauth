import { describe, expect, it, vi } from 'vitest';

const boots = vi.hoisted(
  () => [] as { deps: Record<string, unknown>; options: unknown }[]
);

vi.mock('./realm-keys', () => ({
  bootRealmKeysByName: vi.fn(
    async (deps: Record<string, unknown>, options: unknown) => {
      boots.push({ deps, options });
      return {
        imported: [],
        replaced: [],
        alreadyStored: [],
        inactive: [],
        generated: [],
      };
    }
  ),
}));

import { createRealmKeyProvisioning } from './realm-key-provisioning';

/**
 * The keys of a realm the admin API creates (#694): the key boot step for the
 * realm by name, run over the transaction that created it, with the signer's
 * KEK and algorithms, and no key from the environment.
 */
describe('createRealmKeyProvisioning (#694)', () => {
  it("boots the realm's keys in the caller's transaction, with no environment keys", async () => {
    const kekProvider = { name: 'kek' };
    const log = { info: vi.fn(), warn: vi.fn() };
    const provisioning = createRealmKeyProvisioning({
      kekProvider: kekProvider as never,
      enabledSignatureAlgorithms: ['EdDSA'] as never,
      hybridSigning: false,
      log,
    });
    const tx = { name: 'creating-tx' };

    await provisioning.provision('acme', tx as never);

    expect(boots).toHaveLength(1);
    expect(boots[0]?.deps).toMatchObject({ db: tx, kekProvider, log });
    expect(boots[0]?.options).toEqual({
      realmName: 'acme',
      environmentKeys: {},
    });
  });
});
