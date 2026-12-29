import { describe, expect, it } from 'vitest';

import { applyRealmFile } from '../examples/ci-realm-import/src/apply-realm-file';
import {
  ADMIN_URL,
  createFakeAdmin,
  ISSUER,
  REALM_ID,
  WORKLOAD_TOKEN,
} from '../examples/ci-realm-import/src/fake-admin';
import { createAdminClient } from './index';
import { ApprovalError } from './lib/errors';

/**
 * The CI example (`examples/ci-realm-import`) is what the README points a
 * CI job's author at, so it must keep working. Its own test runs with Node's
 * runner in a project of its own; the npm release's smoke test builds it
 * there against the packed tarball (scripts/sdk-release/smoke.mjs). This runs
 * the same scenario against the sources.
 */
describe('the CI realm import example', () => {
  const setup = () => {
    const fake = createFakeAdmin();
    const client = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: {
        method: 'workload_token',
        issuer: ISSUER,
        workloadToken: () => WORKLOAD_TOKEN,
        scopes: [
          'qauth:admin:read',
          'qauth:admin:write',
          'qauth:admin:security',
        ],
      },
      fetch: fake.fetch,
    });
    return { fake, client };
  };
  const file = { format: 'urn:qauth:realm-file:v1-rc.0' };

  it('plans, waits for the approval and applies the plan once', async () => {
    const { fake, client } = setup();
    fake.approveAfter(3);
    const result = await applyRealmFile({
      client,
      realmId: REALM_ID,
      file,
      reason: 'CI applies realms/acme.json',
      approvalIntervalMs: 5,
    });
    expect(result).toEqual({
      applied: true,
      digest: 'sha256:2f1c0a7e',
      changes: 1,
      secrets: 0,
    });
    expect(fake.applied()).toBe(1);
  });

  it('rejects with a typed error when nobody approves in time', async () => {
    const { fake, client } = setup();
    await expect(
      applyRealmFile({
        client,
        realmId: REALM_ID,
        file,
        reason: 'CI applies realms/acme.json',
        approvalTimeoutMs: 40,
        approvalIntervalMs: 5,
      })
    ).rejects.toBeInstanceOf(ApprovalError);
    expect(fake.applied()).toBe(0);
  });
});
