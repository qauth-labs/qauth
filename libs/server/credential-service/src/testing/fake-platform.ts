import {
  CREDENTIAL_ADAPTER_CONTRACT,
  type CredentialAdapter,
  type CredentialAdapterResource,
  type VendedCredential,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import { vi } from 'vitest';
import { z } from 'zod';

/**
 * TEST SUPPORT — an adapter whose platform is a few values: each location is a place
 * of one account, and each credential is `cred-<n>`. A test changes what it answers
 * with `vi.mocked(…)`.
 */

export const ORIGIN = 'https://code.example';
export const HOUR_MS = 3_600_000;
export const NOW = 1_800_000_000_000;

export const placeOf = (location: string): CredentialAdapterResource => ({
  id: `id-of-${location.split('/').at(-1)}`,
  installationId: '77',
  account: { id: '12', login: 'acme' },
});

/** What the platform gives for what was asked, but for what `otherwise` says. */
export const grantOf = (
  asked: {
    readonly resources: readonly CredentialAdapterResource[];
    readonly permissions: readonly string[];
  },
  otherwise: Partial<VendedCredential> = {}
): VendedCredential => ({
  credential: 'cred-1',
  expiresAt: NOW + HOUR_MS,
  resourceIds: asked.resources.map(({ id }) => id),
  permissions: [...asked.permissions, 'metadata:read'],
  attribution: null,
  usage: {
    gitUsername: 'app',
    deletion: { method: 'DELETE', url: `${ORIGIN}/api/token` },
  },
  ...otherwise,
});

export const configSchema = z.strictObject({
  origin: z.url().default(ORIGIN),
});

export function fakeAdapter(
  members: Partial<CredentialAdapter<{ origin: string }>> = {}
) {
  const platform = {
    contract: CREDENTIAL_ADAPTER_CONTRACT,
    name: 'fake-host',
    configSchema,
    origins: ({ origin }: { origin: string }) => [origin],
    deletable: true,
    impliedPermissions: ['metadata:read'],
    resolveResource: vi.fn(async (location: string) => placeOf(location)),
    vend: vi.fn(async (asked: Parameters<typeof grantOf>[0]) => grantOf(asked)),
    deleteCredential: vi.fn(async () => undefined),
  };
  return Object.assign(platform, members) as typeof platform &
    CredentialAdapter;
}
