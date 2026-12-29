import { join } from 'node:path';

import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';

// The defaults of the two deployment keys (libs/server/config, keys/server.ts).
vi.mock('../../config/env', () => ({
  env: {
    SECURITY_HSTS_ENABLED: true,
    SECURITY_HSTS_MAX_AGE: 31536000,
  },
}));

import { securityHeadersPlugin } from './security-headers';
import {
  NONCE_PLACEHOLDER,
  SECURITY_HEADERS_METADATA_PATH,
  securityHeadersMetadata,
  securityHeadersMetadataText,
} from './security-headers-metadata';

/**
 * The admin console's read-only list of the security headers (#695) is
 * generated from the plugin. This test is the generator: when a header
 * changes, `pnpm nx test auth-server -- -u` rewrites the file, and without
 * `-u` the test fails until the committed file matches.
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..', '..');

async function headersOfAnAnswer() {
  const app = Fastify();
  await app.register(securityHeadersPlugin);
  app.get('/page', async (_request, reply) => {
    reply.header('content-type', 'text/html');
    return '<p>page</p>';
  });
  await app.ready();
  try {
    return (await app.inject({ method: 'GET', url: '/page' })).headers;
  } finally {
    await app.close();
  }
}

describe('the security headers of the admin console (#695)', () => {
  it('is what the plugin sets (regenerate with `pnpm nx test auth-server -- -u`)', async () => {
    await expect(
      securityHeadersMetadataText(await headersOfAnAnswer())
    ).toMatchFileSnapshot(join(REPO_ROOT, SECURITY_HEADERS_METADATA_PATH));
  });

  it('lists the headers the plugin promises, without the transport’s own', async () => {
    const { headers } = securityHeadersMetadata(await headersOfAnAnswer());
    const names = headers.map((header) => header.name);
    expect(names).toEqual(
      expect.arrayContaining([
        'content-security-policy',
        'strict-transport-security',
        'x-frame-options',
        'x-content-type-options',
        'referrer-policy',
      ])
    );
    expect(names).not.toContain('content-type');
    expect(names).not.toContain('content-length');
    expect(names).toEqual([...names].sort());
  });

  it('replaces each nonce, which is new on every answer, and names the keys that change HSTS', () => {
    const { headers } = securityHeadersMetadata({
      'Content-Security-Policy':
        "script-src 'self' 'nonce-abc+/=='; style-src 'nonce-x_y-z'",
      'Strict-Transport-Security': 'max-age=1',
      'Content-Type': 'text/html',
    });
    expect(headers).toEqual([
      {
        name: 'content-security-policy',
        value: `script-src 'self' ${NONCE_PLACEHOLDER}; style-src ${NONCE_PLACEHOLDER}`,
        deploymentKeys: [],
      },
      {
        name: 'strict-transport-security',
        value: 'max-age=1',
        deploymentKeys: ['SECURITY_HSTS_ENABLED', 'SECURITY_HSTS_MAX_AGE'],
      },
    ]);
  });
});
