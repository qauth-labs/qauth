import { vi } from 'vitest';

/**
 * A stub of `repositories.oauthClientSecrets` for a unit test that
 * authenticates a client by its secret (#606): every client holds one secret,
 * whose hash is `secretHash`, as migration 0102 gives a client the hash of its
 * `client_secret_hash`. The test's own `passwordHasher.verifyPassword` decides
 * whether a presented secret matches it.
 */
export function clientSecretsStub(secretHash = 'hash') {
  return {
    listByClient: vi.fn(async (realmId: string, clientId: string) => [
      {
        id: '01900000-0000-7000-8000-0000000005ec',
        realmId,
        clientId,
        slot: 1,
        secretHash,
        label: 'Secret 2026-12-14',
        createdAt: 1_797_206_400_000,
        lastUsedAt: null,
      },
    ]),
    touchLastUsed: vi.fn(async () => undefined),
  };
}
