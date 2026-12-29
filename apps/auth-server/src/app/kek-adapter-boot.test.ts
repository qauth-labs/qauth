import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import {
  signerPlugin,
  type SignerPluginOptions,
} from '@qauth-labs/fastify-plugin-signer';
import { build, type BuildOptions } from 'esbuild';
import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

/**
 * KEK adapters are optional packages (ADR-019 Decision 9, #577, #578, #579). The auth
 * server depends on none of them, and its boot loads one only when
 * `KEK_PROVIDER` names it.
 *
 * The KEK provider is loaded when `app.ts` registers the signer's wiring with
 * `process.env`. Here the wiring is registered the same way, from the auth
 * server's own installation, so the package lookup is the one the server
 * makes. The signer reads no database until its first signature.
 */

const APP_ROOT = resolve(__dirname, '../..');
const WORKSPACE_ROOT = resolve(APP_ROOT, '../..');
const NO_DB = {} as SignerPluginOptions['db'];
const KEK = Buffer.alloc(32, 0x5c).toString('base64');
const KEY_ARN =
  'arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab';

/** Each adapter package with settings it accepts, so the boot reaches the package lookup. */
const ADAPTERS: ReadonlyArray<
  readonly [string, string, Record<string, string>]
> = [
  ['aws-kms', '@qauth-labs/keys-aws-kms', { KEK_AWS_KMS_KEY_ID: KEY_ARN }],
  [
    'vault',
    '@qauth-labs/keys-vault',
    {
      KEK_VAULT_ADDR: 'https://vault.invalid:8200',
      KEK_VAULT_TRANSIT_KEY: 'qauth-kek',
      KEK_VAULT_TOKEN_FILE: '/nonexistent/vault-token',
    },
  ],
  [
    'pkcs11',
    '@qauth-labs/keys-pkcs11',
    {
      KEK_PKCS11_MODULE: '/nonexistent/libsofthsm2.so',
      KEK_PKCS11_SLOT: '0',
      KEK_PKCS11_KEY_LABEL: 'qauth-kek',
      KEK_PKCS11_PIN_PATH: '/nonexistent/pkcs11-pin',
    },
  ],
];

function dependencies(packageJsonPath: string): string[] {
  const manifest = JSON.parse(
    readFileSync(join(WORKSPACE_ROOT, packageJsonPath), 'utf8')
  ) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  return [
    ...Object.keys(manifest.dependencies ?? {}),
    ...Object.keys(manifest.devDependencies ?? {}),
  ];
}

/** Register the signer's wiring as `app.ts` does and wait for the boot. */
async function boot(kekEnv: Record<string, string>) {
  const app = Fastify({ logger: false });
  try {
    await app.register(signerPlugin, {
      db: NO_DB,
      kekEnv,
      enabledSignatureAlgorithms: ['EdDSA'],
      hybridSigning: false,
    });
    await app.ready();
    return app;
  } catch (error) {
    await app.close();
    throw error;
  }
}

describe('the auth server and the KEK adapter packages', () => {
  it.each([
    'apps/auth-server/package.json',
    'libs/fastify/plugins/signer/package.json',
    'libs/server/keys/package.json',
  ])('%s depends on no KEK adapter package', (path) => {
    expect(
      dependencies(path).filter((name) => name.startsWith('@qauth-labs/keys-'))
    ).toEqual([]);
  });

  it.each([
    ['unset', { KEK, NODE_ENV: 'test' }],
    ['local', { KEK_PROVIDER: 'local', KEK, NODE_ENV: 'test' }],
    [
      'local in production',
      { KEK_PROVIDER: 'local', KEK, NODE_ENV: 'production' },
    ],
  ])(
    'starts without the adapter when KEK_PROVIDER is %s',
    async (_what, kekEnv) => {
      const app = await boot(kekEnv);

      expect(typeof app.signer.signJws).toBe('function');
      await app.close();
    }
  );

  // The lookup `loadKekProvider` itself makes: the package is not installed
  // where the auth server would find it.
  it.each(ADAPTERS)(
    'loads the adapter only when KEK_PROVIDER=%s, naming the package to install',
    async (name, adapter, settings) => {
      const error = await boot({
        KEK_PROVIDER: name,
        ...settings,
        NODE_ENV: 'production',
      }).then(
        () => undefined,
        (reason: unknown) => reason
      );

      expect(error).toMatchObject({
        name: 'InvalidConfigurationError',
        details: { variable: 'KEK_PROVIDER', value: name, package: adapter },
      });
      expect((error as Error).message).toContain(
        'whose package is not installed'
      );
    }
  );
});

/**
 * An operator installs an adapter from its build output (#1549): Node strips
 * no types under `node_modules`. Each is built with its target's own options
 * and loaded by Node alone, from where the image has it.
 */
describe('an adapter package as the image installs it', () => {
  let app: string | undefined;

  afterEach(() => {
    if (app !== undefined) rmSync(app, { recursive: true, force: true });
    app = undefined;
  });

  it.each(ADAPTERS)(
    'keys-%s loads from its build output',
    async (name, adapter) => {
      const { options } = (
        JSON.parse(
          readFileSync(
            join(WORKSPACE_ROOT, 'libs/keys', name, 'project.json'),
            'utf8'
          )
        ) as {
          targets: {
            bundle: {
              options: {
                main: string;
                tsConfig: string;
                esbuildConfig: string;
                external?: string[];
              };
            };
          };
        }
      ).targets.bundle;
      app = mkdtempSync(join(tmpdir(), 'qauth-kek-adapter-'));
      const installed = join(app, 'node_modules', adapter);
      await build({
        ...(require(
          join(WORKSPACE_ROOT, options.esbuildConfig)
        ) as BuildOptions),
        absWorkingDir: WORKSPACE_ROOT,
        entryPoints: [options.main],
        outfile: join(installed, 'index.js'),
        bundle: true,
        platform: 'node',
        target: 'esnext',
        format: 'cjs',
        external: options.external ?? [],
        tsconfig: options.tsConfig,
        logLevel: 'silent',
      });

      const script = `
        import(${JSON.stringify(adapter)})
          .then((adapter) => adapter.createKekProvider({ env: {}, warn() {} }))
          .catch((error) => process.stdout.write(error.name + ': ' + error.message));
      `;
      const output = execFileSync(process.execPath, ['--eval', script], {
        cwd: app,
        env: {},
        encoding: 'utf8',
      });
      // The adapter's own refusal: its first missing setting.
      expect(output).toMatch(
        new RegExp(`^InvalidConfigurationError: KEK_PROVIDER=${name} needs `)
      );
    },
    30_000
  );
});
