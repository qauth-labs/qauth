import { execFile } from 'node:child_process';
import {
  existsSync,
  globSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { isBuiltin } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';

import { defined } from '@qauth-labs/shared-testing/defined';
import { build, type BuildOptions, type Metafile } from 'esbuild';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { startRefusingPostgres } from './testing/refusing-postgres';

/**
 * THE BUILD OUTPUT IS WHAT PRODUCTION RUNS (#1549).
 *
 * The image holds the output of `auth-server:build` and Node, nothing else.
 * This suite builds it with the target's own options into a folder outside
 * the workspace, where no `node_modules` of the checkout can stand in for a
 * missing file, and holds it to what the image needs: no TypeScript, no test
 * support, no package it cannot resolve, and every program in it starts.
 */

const APP_ROOT = resolve(__dirname, '..');
const WORKSPACE = resolve(APP_ROOT, '../..');

interface BuildTarget {
  readonly main: string;
  readonly additionalEntryPoints: readonly string[];
  readonly external: readonly string[];
  readonly tsConfig: string;
  readonly esbuildConfig: string;
}

const target = (
  JSON.parse(readFileSync(join(APP_ROOT, 'project.json'), 'utf8')) as {
    targets: { build: { options: BuildTarget } };
  }
).targets.build.options;

/** The operator commands of the image: every entry point but the server. */
const COMMANDS = target.additionalEntryPoints.map((entry) =>
  basename(entry, '.ts')
);

/** Settings a boot accepts, for a database that does not answer: nothing listens on port 1. */
const SETTINGS = {
  DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none',
  JWT_ISSUER: 'http://localhost:3000',
  KEK: Buffer.alloc(32, 1).toString('base64'),
  SESSION_COOKIE_SECRET: 'x'.repeat(48),
  EMAIL_FROM_ADDRESS: 'noreply@example.com',
  EMAIL_BASE_URL: 'http://localhost:3000',
};

let out: string;
let metafile: Metafile;

beforeAll(async () => {
  out = mkdtempSync(join(tmpdir(), 'qauth-bundle-'));
  const config = require(join(WORKSPACE, target.esbuildConfig)) as BuildOptions;
  // The options `@nx/esbuild` adds to the configuration file's.
  ({ metafile } = await build({
    ...config,
    absWorkingDir: WORKSPACE,
    entryPoints: [target.main, ...target.additionalEntryPoints],
    outdir: out,
    bundle: true,
    platform: 'node',
    target: 'esnext',
    format: 'cjs',
    external: [...target.external],
    tsconfig: target.tsConfig,
    metafile: true,
    logLevel: 'silent',
  }));
}, 60_000);

afterAll(() => {
  rmSync(out, { recursive: true, force: true });
});

/** Run a program of the build with `args` and only `env`, and wait for it to end. */
function run(
  program: string,
  args: readonly string[],
  env: Record<string, string> = {}
): Promise<{ code: number; output: string }> {
  return new Promise((done) => {
    execFile(
      process.execPath,
      [join(out, `${program}.js`), ...args],
      { cwd: out, env, timeout: 30_000 },
      (error, stdout, stderr) =>
        done({
          code:
            error === null
              ? 0
              : typeof error.code === 'number'
                ? error.code
                : -1,
          output: stdout + stderr,
        })
    );
  });
}

describe('the build output (#1549)', () => {
  it('is one program for the server, the fetch process, the SMTP process, the picture thread and each operator command', () => {
    expect(COMMANDS).toEqual([
      'break-glass',
      'import-users',
      'keys-create',
      'keys-retire',
      'keys-rewrap',
      'seed-oauth-clients',
      'service-accounts',
    ]);
    for (const name of [
      'main',
      'egress-exchange',
      'smtp-session',
      'png-reencode',
      ...COMMANDS,
    ]) {
      expect(existsSync(join(out, `${name}.js`)), name).toBe(true);
    }
  });

  it('holds no TypeScript file', () => {
    expect(globSync('**/*.{ts,cts,mts,tsx}', { cwd: out })).toEqual([]);
  });

  it('holds no test support', () => {
    const inputs = Object.keys(metafile.inputs);
    expect(inputs).toContain('apps/auth-server/src/app/app.ts');
    expect(
      inputs.filter(
        (file) =>
          !file.includes('node_modules/') &&
          (/\.(test|spec)\./.test(file) ||
            file.startsWith('apps/auth-server/src/testing/'))
      )
    ).toEqual([]);
  });

  it('leaves outside the bundle only what lies beside it', () => {
    const packages = new Set(
      Object.values(metafile.outputs)
        .flatMap((output) => output.imports)
        .filter((imported) => imported.external && !isBuiltin(imported.path))
        .map((imported) => /^(?:@[^/]+\/)?[^/]+/.exec(imported.path)?.[0])
    );
    // `pg` asks for pg-native only when a pool is told to use it, and goes on without it.
    packages.delete('pg-native');
    // A development tool: loaded only for LOG_PRETTY outside production.
    packages.delete('pino-pretty');
    expect([...packages].sort()).toEqual(['@node-rs/argon2', 'zod']);
    for (const name of packages) {
      expect(
        existsSync(join(out, 'node_modules', String(name), 'package.json')),
        name
      ).toBe(true);
    }
  });

  it('names every npm package inside the bundles, for a scan of the image', () => {
    const bundled = new Set(
      Object.values(metafile.outputs)
        .flatMap((output) => Object.entries(output.inputs))
        .filter(([, { bytesInOutput }]) => bytesInOutput > 0)
        .flatMap(
          ([file]) =>
            /^.*node_modules\/((?:@[^/]+\/)?[^/]+)/.exec(file)?.[1] ?? []
        )
    );
    const named = globSync('bundled-packages/**/package.json', {
      cwd: out,
    }).map((file) => {
      const { name, version } = JSON.parse(
        readFileSync(join(out, file), 'utf8')
      ) as {
        name: string;
        version: string;
      };
      expect(file).toBe(
        join('bundled-packages', `${name}@${version}`, 'package.json')
      );
      return name;
    });
    expect(bundled).toContain('fastify');
    expect(new Set(named)).toEqual(bundled);
  });

  it('carries the files the server reads at run time', () => {
    for (const file of [
      'swagger-ui/static/swagger-ui.css',
      'swagger-ui/static/logo.svg',
      'ui-assets/@qauth-labs/ui/theme.css',
      'ui-assets/@qauth-labs/ui/base.css',
      'ui-assets/@fontsource-variable/dm-sans/index.css',
      'ui-assets/@fontsource-variable/jetbrains-mono/index.css',
      'ui-assets/@fontsource/instrument-serif/400.css',
    ]) {
      expect(existsSync(join(out, file)), file).toBe(true);
    }
  });

  it('starts the server, which boots as far as its database', async () => {
    const { code, output } = await run('main', [], {
      ...SETTINGS,
      NODE_ENV: 'production',
      ML_DSA_BACKEND: 'typescript',
      DB_MIGRATION_WAIT_MS: '0',
    });
    expect(code, output).toBe(1);
    expect(output).toContain('Failed to start server');
    expect(output).toContain('ECONNREFUSED');
  }, 60_000);

  it.each(COMMANDS)(
    'starts the %s command',
    async (name) => {
      // No command takes this option: each reads its arguments and refuses it.
      const { code, output } = await run(name, ['--no-such-option'], SETTINGS);
      expect(code, output).toBe(2);
      expect(output).toContain('--no-such-option');
    },
    60_000
  );

  // #1852: drizzle-orm's error of a failed query quotes its SQL and values.
  it.each([
    [
      'keys-create',
      ['--purpose=token_signing', '--algorithm=ES384', '--realm=marked-value'],
    ],
    ['service-accounts', ['disable', '--name=marked-value']],
    ['seed-oauth-clients', ['--manifest=seed.json', '--rotate']],
  ])(
    'prints no SQL and no value of a query the database refuses %s, and says what failed',
    async (name, args) => {
      writeFileSync(
        join(out, 'seed.json'),
        JSON.stringify({
          realm: 'marked-value',
          clients: [
            {
              client_id: 'svc',
              name: 'Service',
              grant_types: ['client_credentials'],
            },
          ],
        })
      );
      const database = await startRefusingPostgres(
        'permission denied for table realms'
      );
      try {
        const { code, output } = await run(name, args, {
          ...SETTINGS,
          DATABASE_URL: database.url,
          ML_DSA_BACKEND: 'typescript',
        });

        expect(code, output).toBe(1);
        expect(output).toContain(
          'the database refused a query: error: permission denied for table realms'
        );
        expect(database.refused.join('\n')).toMatch(/select .*"realms"/);
        expect(output).not.toMatch(/select |Failed query|params:/i);
        expect(output).not.toContain('marked-value');
        expect(output).not.toMatch(/^\s+at /m);
      } finally {
        await database.close();
      }
    },
    60_000
  );

  it.each([
    ['a fetch process', 'egress-exchange.js'],
    ['an SMTP process', 'smtp-session.js'],
    ['the picture thread', 'png-reencode.js'],
  ])(
    'compiles the program of %s, which needs no other file',
    async (_name, file) => {
      const program = readFileSync(join(out, file), 'utf8');
      const required = [...program.matchAll(/\brequire\("([^"]+)"\)/g)].map(
        ([, name]) => name
      );
      expect(required.length).toBeGreaterThan(0);
      expect(required.filter((name) => !isBuiltin(defined(name)))).toEqual([]);
    }
  );
});
