import { join } from 'node:path';

import { PASSWORD_LADDER_POLICY } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { describe, expect, it } from 'vitest';

import {
  SIGN_IN_FACTS_METADATA_PATH,
  signInFactsMetadata,
  signInFactsMetadataText,
} from './sign-in-facts-metadata';

/**
 * The admin console's read-only sign-in values (#696) are generated from the
 * server. This test is the generator: when one changes,
 * `pnpm nx test auth-server -- -u` rewrites the file, and without `-u` the
 * test fails until the committed file matches.
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..', '..');

describe('the fixed sign-in values of the admin console (#696)', () => {
  it('is what the server runs on (regenerate with `pnpm nx test auth-server -- -u`)', async () => {
    await expect(signInFactsMetadataText()).toMatchFileSnapshot(
      join(REPO_ROOT, SIGN_IN_FACTS_METADATA_PATH)
    );
  });

  it('shows the codes every authenticator app reads, a ladder that never locks, and the floor', () => {
    expect(signInFactsMetadata()).toMatchObject({
      totp: { algorithm: 'SHA1', digits: 6, periodSeconds: 30 },
      ladder: { firstWaitSeconds: 1, hardCeiling: 100 },
      bruteForceFloor: {
        maxAttempts: 5,
        minLockoutSeconds: 900,
        maxLockoutSeconds: 86_400,
      },
    });
  });

  it('takes the floor of a realm’s thresholds from the ladder’s own numbers (#1603)', () => {
    const { bruteForceFloor } = signInFactsMetadata();
    expect(bruteForceFloor.maxAttempts).toBe(
      PASSWORD_LADDER_POLICY.freeFailures
    );
    expect(bruteForceFloor.minLockoutSeconds * 1_000).toBe(
      PASSWORD_LADDER_POLICY.maxWaitMs
    );
  });
});
