import { EGRESS_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-egress';
import { CredentialAdapterPackageError } from '@qauth-labs/server-credential-service';
import Fastify, { type FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  credentialServicePlugin,
  type CredentialServicePluginOptions,
} from './fastify-plugin-credential-service';

const apps: FastifyInstance[] = [];

afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

const PACKAGE = '@example/qauth-adapter-fake';

/** The log lines of a boot with these options, and what it decorated. */
async function boot(options: Partial<CredentialServicePluginOptions> = {}) {
  const lines: Record<string, unknown>[] = [];
  const app = Fastify({
    logger: {
      level: 'info',
      stream: { write: (line: string) => lines.push(JSON.parse(line)) },
    },
  });
  apps.push(app);
  await app.register(
    fp(
      async (instance) => {
        instance.decorate('egress', { request: vi.fn() } as never);
      },
      { name: EGRESS_PLUGIN_NAME }
    )
  );
  await app.register(credentialServicePlugin, {
    packages: [PACKAGE],
    authorityTreeEnabled: true,
    pluginApiEnabled: true,
    nodeEnv: 'test',
    ...options,
  });
  await app.ready();
  return { app, lines };
}

describe('credentialServicePlugin (#1716)', () => {
  it('has no adapter and logs nothing where none is listed', async () => {
    const { app, lines } = await boot({ packages: [] });
    expect(app.credentialService.adapters.size).toBe(0);
    expect(lines).toEqual([]);
  });

  it.each([
    ['plugin-api-off', { pluginApiEnabled: false }],
    ['authority-tree-off', { authorityTreeEnabled: false }],
  ])(
    'names a package it does not load in a warning that says %s',
    async (reason, switches) => {
      const { app, lines } = await boot(switches);
      expect(app.credentialService.adapters.size).toBe(0);
      expect(lines).toEqual([
        expect.objectContaining({
          level: 40,
          credentialAdapter: PACKAGE,
          reason,
          msg: expect.stringContaining(`${PACKAGE} is not loaded`),
        }),
      ]);
    }
  );

  it('fails the boot for a package that cannot be used', async () => {
    await expect(
      boot({
        testSupport: {
          readManifest: async () => '{"contract":"qauth-credential-adapter/0"}',
        },
      })
    ).rejects.toBeInstanceOf(CredentialAdapterPackageError);
  });

  it('refuses the test support outside a test', async () => {
    await expect(
      boot({ nodeEnv: 'production', testSupport: {} })
    ).rejects.toThrow('refused unless NODE_ENV is test');
  });
});
